"""INTG-SCM-TAB-RETIRE-01 part B: the Legacy settings card on Integrations > Connections, and its Clear.

- The card lists every legacy setting that has a value (`GITLAB_URL`, `GITLAB_API_TOKEN`, `GITHUB_API_TOKEN`,
  `JIRA_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `AZURE_DEVOPS_TOKEN`), each with its source (database or environment) and
  its state (replaced by a connection, not replaced, serves Boards, not used on its own); it is hidden when none has a
  value. A secret's value is never printed; a plain value stored in the database is; an environment value is not.
- Clear is a POST per key, admin only: the value becomes empty through `SettingsService`, and one `settings_update`
  audit row says so (`<KEY>: changed` for a secret, `old -> (empty)` for a plain value), the same row the Settings tab's
  save wrote before it was retired. A value the deployment sets has no button. A key older issues still read is refused, and `GITLAB_URL` is
  offered only when no older issue uses it and an enabled saved GitLab connection serves its host (owner Q4 a).
- The legacy GitLab "Test Connection" (`config.test_gitlab`) is gone (owner Q3 a): the route answers 404 and the page has no
  test button (part D: the tab itself is gone, its address redirects).
"""
import os
import unittest

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import sql_counter  # noqa: E402
from tests import test_intg_legacy_row_kept as kept  # noqa: E402

LIST = '/config/integrations/'
CLEAR = '/config/integrations/legacy/{}/clear'
GITLAB_URL = 'https://gitlab.legacy.example/'
ADO_TOKEN = 'ado-pat-LEGACYCARD-0123456789abcdef'
GITLAB_TOKEN = kept.base.LEGACY_TOKEN


class _Case(kept._Case):

    def setUp(self):
        super().setUp()
        self._wipe()

    def tearDown(self):
        self._wipe()
        super().tearDown()

    def _wipe(self):
        from models import AuditLog
        self.db.session.rollback()
        self.db.session.query(AuditLog).filter(AuditLog.action == 'settings_update').delete()
        self.db.session.commit()

    def environment(self, **values):
        from unittest.mock import patch
        patcher = patch.dict(os.environ, values)
        patcher.start()
        self.addCleanup(patcher.stop)

    def card(self, page):
        """The Legacy settings card, or None when the page has none."""
        marker = 'data-legacy-settings>'
        return page.split(marker, 1)[1].split('<div class="row g-3">', 1)[0] if marker in page else None

    def line(self, page, key):
        """The card's row of a setting, or None."""
        card = self.card(page)
        marker = f'data-legacy-setting="{key}"'
        if card is None or marker not in card:
            return None
        return card.split(marker, 1)[1].split('</tr>', 1)[0]

    def stored(self, key):
        from models import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return None if row is None else row.value

    def audits(self):
        from models import AuditLog
        self.db.session.expire_all()
        return AuditLog.query.filter_by(action='settings_update').order_by(AuditLog.id).all()

    def clear(self, key, client=None, follow=False):
        return (client or self.admin()).post(CLEAR.format(key), follow_redirects=follow)

    def disable_only_connection(self):
        response = self.admin().post(f'/config/integrations/{self.only_connection().id}/disable')
        self.assertEqual(response.status_code, 302)

    def ado_connection(self, issues):
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(provider='azure_devops', edition='cloud', name='Azure DevOps acme',
                                          web_url='https://dev.azure.com/acme', host='dev.azure.com',
                                          auth_kind='pat', issues_enabled=issues, scm_enabled=True, enabled=True)
        self.db.session.add(row)
        self.db.session.commit()
        return row


class CardTest(_Case):

    def test_the_card_is_hidden_while_no_legacy_setting_has_a_value(self):
        page = self.page(LIST)
        self.assertIsNone(self.card(page))
        self.assertNotIn('id="legacy-settings"', page)

    def test_a_setting_that_is_set_to_nothing_does_not_show(self):
        self.setting('GITLAB_URL', '')
        self.setting('JIRA_EMAIL', '   ')
        self.assertIsNone(self.card(self.page(LIST)))

    def test_every_set_key_has_a_row_with_its_source_and_never_a_secret_value(self):
        self.setting('GITLAB_URL', GITLAB_URL)
        self.setting('GITLAB_API_TOKEN', GITLAB_TOKEN, secret=True)
        self.setting('GITHUB_API_TOKEN', kept.GITHUB_TOKEN, secret=True)
        self.legacy_jira()
        self.setting('AZURE_DEVOPS_TOKEN', ADO_TOKEN, secret=True)
        page = self.page(LIST)
        keys = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
                'AZURE_DEVOPS_TOKEN')
        for key in keys:
            line = self.line(page, key)
            self.assertIsNotNone(line, key)
            self.assertIn('Set (database)', line, key)
        self.assertEqual(self.card(page).count('data-legacy-setting="'), len(keys))
        self.assertIn('7 set', self.card(page))
        # a plain value is shown as the Settings page showed it; a secret never is
        self.assertIn('https://gitlab.legacy.example/', self.line(page, 'GITLAB_URL'))
        self.assertIn(kept.JIRA_EMAIL, self.line(page, 'JIRA_EMAIL'))
        for token in (GITLAB_TOKEN, kept.GITHUB_TOKEN, kept.JIRA_TOKEN, ADO_TOKEN):
            self.assertNotIn(token, page)
        for key in ('GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_API_TOKEN', 'AZURE_DEVOPS_TOKEN'):
            self.assertIn('secret · set', self.line(page, key), key)

    def test_the_card_names_only_the_keys_that_have_a_value(self):
        self.setting('GITHUB_API_TOKEN', kept.GITHUB_TOKEN, secret=True)
        page = self.page(LIST)
        self.assertIn('1 set', self.card(page))
        self.assertIsNotNone(self.line(page, 'GITHUB_API_TOKEN'))
        for key in ('GITLAB_URL', 'GITLAB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'AZURE_DEVOPS_TOKEN'):
            self.assertIsNone(self.line(page, key), key)

    def test_a_key_no_connection_replaced_is_not_replaced(self):
        self.legacy_gitlab()
        self.legacy_github()
        page = self.page(LIST)
        for key in ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN'):
            line = self.line(page, key)
            self.assertIn('data-legacy-state="not_replaced"', line, key)
            self.assertIn('convert it to a connection there', line, key)

    def test_a_key_a_saved_connection_replaced_names_the_connection(self):
        self.legacy_gitlab()
        self.legacy_github()
        self.replace_gitlab()
        self.replace_github()
        page = self.page(LIST)
        gitlab_id = next(c.id for c in self.connections() if c.provider == 'gitlab')
        for key in ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN'):
            line = self.line(page, key)
            self.assertIn('Replaced', line, key)
            self.assertIn('serves this host instead', line, key)
        self.assertIn(f'/config/integrations/{gitlab_id}/edit', self.line(page, 'GITLAB_URL'))
        self.assertIn('Legacy host, saved', self.line(page, 'GITLAB_API_TOKEN'))

    def test_the_azure_devops_token_beside_a_connection_with_issues_off_serves_boards(self):
        self.setting('AZURE_DEVOPS_TOKEN', ADO_TOKEN, secret=True)
        self.ado_connection(issues=False)
        line = self.line(self.page(LIST), 'AZURE_DEVOPS_TOKEN')
        self.assertIn('Serves Boards work items', line)
        self.assertIn('Issues off', line)
        self.assertNotIn('serves this host instead', line)

    def test_the_azure_devops_token_beside_a_connection_with_issues_on_is_replaced(self):
        self.setting('AZURE_DEVOPS_TOKEN', ADO_TOKEN, secret=True)
        self.ado_connection(issues=True)
        line = self.line(self.page(LIST), 'AZURE_DEVOPS_TOKEN')
        self.assertIn('serves this host instead', line)
        self.assertNotIn('Serves Boards work items', line)

    def test_a_setting_without_its_address_stands_alone(self):
        self.setting('GITLAB_API_TOKEN', GITLAB_TOKEN, secret=True)
        self.setting('JIRA_EMAIL', kept.JIRA_EMAIL)
        page = self.page(LIST)
        self.assertIn('No legacy GitLab connection is built without GITLAB_URL', self.line(page, 'GITLAB_API_TOKEN'))
        self.assertIn('No legacy Jira connection is built without JIRA_URL', self.line(page, 'JIRA_EMAIL'))

    def test_the_older_issue_count_comes_with_the_key_the_older_issues_read(self):
        self.legacy_gitlab()
        self.legacy_github()
        self.replace_gitlab()
        self.replace_github()
        self.links('gitlab', 3)
        self.links('github', 1)
        page = self.page(LIST)
        self.assertIn('Used by 3 older issues', self.line(page, 'GITLAB_URL'))
        self.assertIn('Used by 1 older issue', self.line(page, 'GITHUB_API_TOKEN'))
        self.assertNotIn('older issue', self.line(page, 'GITLAB_API_TOKEN'), 'the token is not what older issues read')

    def test_an_environment_value_shows_its_source_and_neither_a_value_nor_a_button(self):
        self.environment(JIRA_EMAIL='env-jira@acme.example', AZURE_DEVOPS_TOKEN='ado-ENVIRONMENT-TOKEN-xyz')
        page = self.page(LIST)
        for key in ('JIRA_EMAIL', 'AZURE_DEVOPS_TOKEN'):
            line = self.line(page, key)
            self.assertIn('Set (environment, legacy setting)', line, key)
            self.assertIn('remove the variable from the deployment', line, key)
            self.assertNotIn('<button', line, key)
            self.assertNotIn('<details', line, key)
            self.assertNotIn('legacy/' + key + '/clear', line, key)
        self.assertNotIn('env-jira@acme.example', page)
        self.assertNotIn('ado-ENVIRONMENT-TOKEN-xyz', page)

    def test_a_database_row_with_text_wins_over_the_environment(self):
        self.environment(JIRA_EMAIL='env-jira@acme.example')
        self.setting('JIRA_EMAIL', kept.JIRA_EMAIL)
        line = self.line(self.page(LIST), 'JIRA_EMAIL')
        self.assertIn('Set (database)', line)
        self.assertIn('<details', line)

    def test_a_cleared_row_hides_the_environment_value_it_shadows(self):
        self.environment(JIRA_EMAIL='env-jira@acme.example')
        self.setting('JIRA_EMAIL', '')
        self.assertIsNone(self.card(self.page(LIST)), 'an empty row means empty, as SettingsService reads it')

    def test_the_card_adds_no_second_issue_link_query(self):
        self.legacy_gitlab()
        self.legacy_github()
        self.replace_gitlab()
        self.replace_github()
        self.links('gitlab', 1)
        self.links('github', 1)
        client = self.admin()
        with sql_counter.statements(self.db.engine) as statements:
            page = client.get(LIST).get_data(as_text=True)
        self.assertIsNotNone(self.card(page))
        self.assertEqual(len([s for s in statements if 'FROM issue_link' in s]), 1)

    def test_the_virtual_gitlab_row_no_longer_points_at_the_tab_for_its_test(self):
        self.legacy_gitlab()
        page = self.page(LIST)
        self.assertIn('Not tested here: convert to a connection to test it.', page)
        self.assertNotIn('tested on the SCM Integration tab', page)

    def connections(self):
        from models.native import NativeIntegrationConnection
        return self.db.session.query(NativeIntegrationConnection).all()


class ClearTest(_Case):

    def test_a_plain_value_is_cleared_and_audited_with_what_it_was(self):
        self.legacy_jira()
        response = self.clear('JIRA_EMAIL')
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/config/integrations/#legacy-settings'),
                        response.headers['Location'])
        self.assertEqual(self.stored('JIRA_EMAIL'), '')
        self.assertEqual(self.stored('JIRA_URL'), 'https://acme.atlassian.net', 'only the one key')
        (audit,) = self.audits()
        self.assertEqual((audit.target_type, audit.action), ('system_setting', 'settings_update'))
        self.assertIn(f'JIRA_EMAIL: {kept.JIRA_EMAIL} → (empty)', audit.detail)
        self.assertIn('in scm-integration', audit.detail)
        self.assertIsNone(self.line(self.page(LIST), 'JIRA_EMAIL'))
        self.assertIsNotNone(self.line(self.page(LIST), 'JIRA_URL'))

    def test_a_secret_is_cleared_and_audited_without_its_value(self):
        self.legacy_jira()
        self.assertEqual(self.clear('JIRA_API_TOKEN').status_code, 302)
        self.assertEqual(self.stored('JIRA_API_TOKEN'), '')
        from models import SystemSetting
        self.assertTrue(self.db.session.get(SystemSetting, 'JIRA_API_TOKEN').is_secret)
        (audit,) = self.audits()
        self.assertIn('JIRA_API_TOKEN: changed', audit.detail)
        self.assertNotIn(kept.JIRA_TOKEN, audit.detail)
        self.assertNotIn('→', audit.detail)

    def test_the_audit_row_is_the_one_the_settings_tab_writes(self):
        """The detail the Settings tab's save wrote for the same change before part D retired it (`<KEY>: changed`)."""
        self.setting('GITHUB_API_TOKEN', kept.GITHUB_TOKEN, secret=True)
        self.clear('GITHUB_API_TOKEN')
        (audit,) = self.audits()
        self.assertEqual(audit.detail, 'Changed 1 setting(s) in scm-integration: GITHUB_API_TOKEN: changed')

    def test_the_page_says_it_was_cleared(self):
        self.legacy_jira()
        page = self.clear('JIRA_EMAIL', follow=True).get_data(as_text=True)
        self.assertIn('JIRA_EMAIL was cleared.', page)

    def test_clearing_a_value_the_deployment_sets_changes_nothing(self):
        self.environment(AZURE_DEVOPS_TOKEN='ado-ENVIRONMENT-TOKEN-xyz')
        page = self.clear('AZURE_DEVOPS_TOKEN', follow=True).get_data(as_text=True)
        self.assertIn('remove the variable from the deployment', page)
        self.assertIsNone(self.stored('AZURE_DEVOPS_TOKEN'), 'no row was written to shadow the variable')
        self.assertEqual(self.audits(), [])

    def test_a_key_with_no_value_is_refused_quietly(self):
        page = self.clear('JIRA_EMAIL', follow=True).get_data(as_text=True)
        self.assertIn('has no value to clear', page)
        self.assertEqual(self.audits(), [])
        self.assertIsNone(self.stored('JIRA_EMAIL'))

    def test_only_a_legacy_key_can_be_cleared(self):
        self.setting('DASHBOARD_URL', 'https://dash.example')
        self.setting('KEYCLOAK_CLIENT_SECRET', 'kc-secret', secret=True)
        for key in ('DASHBOARD_URL', 'KEYCLOAK_CLIENT_SECRET', 'RENOVATE_REFRESH_ENABLED', 'nope'):
            self.assertEqual(self.clear(key).status_code, 404, key)
        self.assertEqual(self.stored('DASHBOARD_URL'), 'https://dash.example')
        self.assertEqual(self.stored('KEYCLOAK_CLIENT_SECRET'), 'kc-secret')
        self.assertEqual(self.audits(), [])

    def test_the_clear_is_the_administrators(self):
        self.legacy_jira()
        for user_id in ('intg03b-secadmin', 'intg03b-dev'):
            response = self.clear('JIRA_EMAIL', client=self.client_as(user_id))
            self.assertEqual(response.status_code, 302, user_id)
            self.assertNotIn('/config/integrations', response.headers['Location'], user_id)
        self.assertEqual(self.stored('JIRA_EMAIL'), kept.JIRA_EMAIL)
        self.assertEqual(self.audits(), [])

    def test_an_anonymous_post_is_sent_to_sign_in(self):
        self.legacy_jira()
        response = self.app.test_client().post(CLEAR.format('JIRA_EMAIL'))
        self.assertIn(response.status_code, (302, 401))
        self.assertNotIn('legacy-settings', response.headers.get('Location', ''))
        self.assertEqual(self.stored('JIRA_EMAIL'), kept.JIRA_EMAIL)

    def test_a_clear_button_is_a_details_confirmation_with_the_csrf_token_and_no_script(self):
        self.legacy_jira()
        card = self.card(self.page(LIST))
        line = self.line(self.page(LIST), 'JIRA_EMAIL')
        self.assertIn('<details', line)
        self.assertIn('<summary', line)
        self.assertIn('action="/config/integrations/legacy/JIRA_EMAIL/clear"', line)
        self.assertIn('name="csrf_token"', line)
        self.assertNotIn('confirm(', card)
        self.assertNotIn('onclick', card)
        self.assertNotIn('<script', card)

    def test_the_confirmation_says_what_the_clear_ends(self):
        self.legacy_jira()
        page = self.page(LIST)
        self.assertIn('Clearing JIRA_URL removes the legacy Jira connection', self.line(page, 'JIRA_URL'))
        self.assertIn('The value is removed and the change is audited.', self.line(page, 'JIRA_EMAIL'))
        token = self.line(page, 'JIRA_API_TOKEN')
        self.assertIn('The credential is removed and the change is audited; its value is not recorded.', token)
        self.assertIn('The legacy Jira connection stops working until a saved connection takes the host.', token)

    def test_a_key_older_issues_read_is_refused_in_the_page_and_by_the_post(self):
        self.legacy_github()
        self.replace_github()
        self.links('github', 2)
        line = self.line(self.page(LIST), 'GITHUB_API_TOKEN')
        self.assertIn('data-clear-unavailable="kept"', line)
        self.assertIn('disabled', line)
        self.assertNotIn('<details', line)
        page = self.clear('GITHUB_API_TOKEN', follow=True).get_data(as_text=True)
        self.assertIn('Older issues still use this setting', page)
        self.assertEqual(self.stored('GITHUB_API_TOKEN'), kept.GITHUB_TOKEN)
        self.assertEqual(self.audits(), [])

    def test_a_replaced_key_nothing_reads_can_be_cleared(self):
        self.legacy_github()
        self.replace_github()
        self.assertIn('<details', self.line(self.page(LIST), 'GITHUB_API_TOKEN'))
        self.assertEqual(self.clear('GITHUB_API_TOKEN').status_code, 302)
        self.assertEqual(self.stored('GITHUB_API_TOKEN'), '')

    def test_a_legacy_gitlab_token_can_be_cleared_while_older_issues_use_the_address(self):
        self.legacy_gitlab()
        self.replace_gitlab()
        self.links('gitlab', 13)
        page = self.page(LIST)
        self.assertIn('<details', self.line(page, 'GITLAB_API_TOKEN'))
        self.assertIn('data-clear-unavailable="kept"', self.line(page, 'GITLAB_URL'))


class GitLabUrlClearTest(_Case):
    """Owner Q4 a: offered only when no older issue uses it and a saved GitLab connection serves its host."""

    def test_offered_when_no_older_issue_uses_it_and_a_connection_serves_the_host(self):
        self.legacy_gitlab()
        self.replace_gitlab()
        line = self.line(self.page(LIST), 'GITLAB_URL')
        self.assertIn('data-legacy-clear="allowed"', line)
        self.assertIn('<details', line)
        self.assertIn('the saved connection Legacy host, saved serves the host', line)
        response = self.clear('GITLAB_URL')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.stored('GITLAB_URL'), '')
        (audit,) = self.audits()
        self.assertIn('GITLAB_URL: https://gitlab.legacy.example/ → (empty)', audit.detail)

    def test_refused_while_an_older_issue_uses_it(self):
        self.legacy_gitlab()
        self.replace_gitlab()
        self.links('gitlab', 1)
        line = self.line(self.page(LIST), 'GITLAB_URL')
        self.assertIn('data-clear-unavailable="kept"', line)
        self.assertIn('1 older issue still uses this setting', line)
        self.assertNotIn('<details', line)
        page = self.clear('GITLAB_URL', follow=True).get_data(as_text=True)
        self.assertIn('Older issues still use this setting', page)
        self.assertEqual(self.stored('GITLAB_URL'), GITLAB_URL)
        self.assertEqual(self.audits(), [])

    def test_refused_while_no_saved_connection_serves_the_host(self):
        self.legacy_gitlab()
        line = self.line(self.page(LIST), 'GITLAB_URL')
        self.assertIn('data-clear-unavailable="no_connection"', line)
        self.assertIn('No enabled saved GitLab connection serves this address yet', line)
        self.assertNotIn('<details', line)
        page = self.clear('GITLAB_URL', follow=True).get_data(as_text=True)
        self.assertIn('No saved GitLab connection serves this address yet', page)
        self.assertEqual(self.stored('GITLAB_URL'), GITLAB_URL)
        self.assertEqual(self.audits(), [])

    def test_refused_when_the_connection_that_took_the_host_is_switched_off(self):
        self.legacy_gitlab()
        self.replace_gitlab()
        self.disable_only_connection()
        line = self.line(self.page(LIST), 'GITLAB_URL')
        self.assertIn('data-clear-unavailable="no_connection"', line)
        self.assertEqual(self.clear('GITLAB_URL').status_code, 302)
        self.assertEqual(self.stored('GITLAB_URL'), GITLAB_URL)

    def test_a_connection_of_another_host_does_not_serve_it(self):
        self.legacy_gitlab()
        self.save_new(web_url='https://gitlab.other.example', name='Other host')
        line = self.line(self.page(LIST), 'GITLAB_URL')
        self.assertIn('data-clear-unavailable="no_connection"', line)
        self.assertEqual(self.stored('GITLAB_URL'), GITLAB_URL)

    def test_closed_links_count_because_a_closed_issue_is_read_again(self):
        """Part C settled it: a closed link's tracker is reopened when its finding becomes active again (see
        `test_intg_15_adopt_legacy_links.ClosedLinksAreReadAgainTest`), so `legacy_kept` counts closed links and the
        note says why instead of promising the setting can go once the issues are closed."""
        from models import IssueLink
        self.legacy_gitlab()
        self.replace_gitlab()
        self.links('gitlab', 2)
        IssueLink.query.update({'status': 'closed'})
        self.db.session.commit()
        line = self.line(self.page(LIST), 'GITLAB_URL')
        self.assertIn('data-clear-unavailable="kept"', line)
        self.assertIn('2 older issues still use this setting (closed issues count: one is reopened if its finding '
                      'becomes active again)', line)
        self.assertNotIn('recreated or closed', line)

    def test_offered_once_the_older_issues_were_moved_to_the_connection(self):
        """The owner's one-time move (`legacy_links.adopt_gitlab_links`) ends the need: the same card then offers the
        Clear by the rule that already stood, and the clear works."""
        from services.integrations import legacy_links
        from utils.audit import human_actor
        from models import IssueLink, User
        self.legacy_gitlab()
        self.replace_gitlab()
        for number in (1, 2):
            type(self)._next_finding += 1
            self.db.session.add(IssueLink(
                finding_id=self._next_finding, tracker_type='gitlab', issue_number=str(number), status='closed',
                tracker_project_ref='grp/app', issue_url=f'https://gitlab.legacy.example/grp/app/-/issues/{number}'))
        self.db.session.commit()
        before = self.line(self.page(LIST), 'GITLAB_URL')
        self.assertIn('data-clear-unavailable="kept"', before)
        self.assertEqual(self.clear('GITLAB_URL').status_code, 302)
        self.assertEqual(self.stored('GITLAB_URL'), GITLAB_URL, 'refused while two older issues use it')
        actor = human_actor(self.db.session.get(User, 'intg03b-admin'))
        legacy_links.adopt_gitlab_links(self.db.session, actor, 2, apply=True)
        after = self.line(self.page(LIST), 'GITLAB_URL')
        self.assertIn('data-legacy-clear="allowed"', after)
        self.assertNotIn('older issue', after)
        self.assertEqual(self.clear('GITLAB_URL').status_code, 302)
        self.assertEqual(self.stored('GITLAB_URL'), '')
        self.db.session.query(IssueLink).delete()
        self.db.session.commit()

    def test_an_address_the_deployment_sets_has_no_button(self):
        self.environment(GITLAB_URL='https://gitlab.env.example')
        self.save_new(web_url='https://gitlab.env.example', name='Env host')
        line = self.line(self.page(LIST), 'GITLAB_URL')
        self.assertIn('Set (environment, legacy setting)', line)
        self.assertNotIn('<details', line)
        self.assertNotIn('<button', line)


class TestButtonGoneTest(_Case):

    def test_the_route_answers_404_for_an_administrator_too(self):
        for data in ({}, {'GITLAB_URL': 'https://gitlab.legacy.example', 'GITLAB_API_TOKEN': GITLAB_TOKEN}):
            response = self.admin().post('/config/test/gitlab', json=data)
            self.assertEqual(response.status_code, 404, data)

    def test_no_endpoint_and_no_test_registration_is_left(self):
        from routes.config import SETTINGS_TEST_ENDPOINTS
        self.assertNotIn('config.test_gitlab', {rule.endpoint for rule in self.app.url_map.iter_rules()})
        self.assertEqual([key for key in SETTINGS_TEST_ENDPOINTS if key[0] == 'scm-integration'], [])
        self.assertNotIn('config.test_gitlab', SETTINGS_TEST_ENDPOINTS.values())

    def test_the_tab_is_gone_and_the_connections_page_has_no_legacy_test_button(self):
        """Part D: the old tab's address redirects (tests/test_intg_15_tab_retired.py); the keys are on the card."""
        self.legacy_gitlab()
        response = self.admin().get('/config/settings/scm-integration')
        self.assertEqual(response.status_code, 301)
        page = self.admin().get(LIST).get_data(as_text=True)
        self.assertNotIn('/config/test/gitlab', page)
        self.assertIn('data-legacy-setting="GITLAB_URL"', page)
        self.assertIn('data-legacy-setting="GITLAB_API_TOKEN"', page)


class ConsistencyTest(unittest.TestCase):

    def test_the_secret_keys_of_the_card_are_the_settings_pages_secrets(self):
        from routes.config import SECRET_SETTING_KEYS
        from services.integrations import connections
        every = {key for keys in connections.LEGACY_SETTING_KEYS.values() for key in keys}
        self.assertEqual(connections.LEGACY_SECRET_KEYS, every & SECRET_SETTING_KEYS)

    def test_the_credentials_of_connected_features_point_at_the_card(self):
        from services import outbound_registry
        by_key = {path.key: path for path in outbound_registry.PATHS}
        for key in ('github_issues', 'jira', 'azure_devops'):
            self.assertEqual(by_key[key].settings_link,
                             ('integration_connections.list_connections', {'_anchor': 'legacy-settings'}), key)
        self.assertEqual(by_key['connection_tests'].settings_link, ('integration_connections.list_connections', {}))

    def test_the_card_template_has_no_raw_hex_and_no_inline_script(self):
        import re
        text = (kept.base.ROOT / 'templates/config/integration_connections.html').read_text()
        card = text.split('data-legacy-settings>', 1)[1].split('<div class="row g-3">', 1)[0]
        self.assertEqual(re.findall(r'#[0-9a-fA-F]{3,8}\b(?![^<]*>)', card.replace('&#', '')), [])
        self.assertNotIn('<script', card)
        self.assertNotIn('onclick', card)


if __name__ == '__main__':
    unittest.main()
