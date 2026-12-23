"""INTG-05 follow-up: "Convert to a connection" for the legacy Jira and GitHub settings (routes/integration_connections.py).

GitLab already had it (INTG-03 D3). The same action now exists for `JIRA_URL` + `JIRA_EMAIL` + `JIRA_API_TOKEN` and for
`GITHUB_API_TOKEN`:

- `?from_legacy=jira` prefills a Jira Cloud form (https address from `JIRA_URL`, the account e-mail from `JIRA_EMAIL`,
  Issues on); `?from_legacy=github` prefills a github.com, personal access token form with Issues on and SCM on. The
  Issues box is already settled, so the client-side "follows the provider" default does not touch it. No credential is
  ever prefilled, rendered or audited: the administrator types it again, so it never lives in two places.
- The list shows the button on a legacy Jira (Cloud) and GitHub row while no saved connection replaces it; a Jira that is not a Cloud site converts to a Jira Data Center form (INTG-06 part
  B: the address with its context path, a personal access token to type).
- Azure DevOps (INTG-05 follow-up, 2026-10-04): `?from_legacy=azure_devops` prefills an Azure DevOps Services form when
  exactly one organization is known (the first segment of the `org/project` ref of the legacy issue links and of the
  Azure DevOps project mappings, or the organization in a link's address); with none, or several, the button stays off
  and says which case it is (several: it names them).
- Saving a converted connection is a normal create; links with `connection_id` NULL keep the legacy transport and
  nothing rewrites them.
- The page is the administrator's.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import test_intg_03_connections as base  # noqa: E402

JIRA_EMAIL = 'legacy-bot@acme.example'
JIRA_TOKEN = 'ATATT3xFfGF0LEGACYCONVERTJIRATOKEN00000000000aaaa'
GITHUB_TOKEN = 'github_pat_LEGACYCONVERT_0123456789abcdef'
NEW_JIRA_TOKEN = 'ATATT3xFfGF0LEGACYCONVERTNEWJIRA00000000000bbbb'
NEW_GITHUB_TOKEN = 'github_pat_LEGACYCONVERT_NEW_0123456789abcdef'
ADO_TOKEN = 'ado-LEGACYCONVERT-token-0123456789abcdefghijklmnopqrstuvwxyz'
NEW_ADO_TOKEN = 'ado-LEGACYCONVERT-NEW-token-0123456789abcdefghijklmnopqrstuvwx'
FORM = '/config/integrations/new'


class _ConvertCase(base._PageCase):

    def setting(self, key, value, secret=False):
        self.app.config['SETTINGS_SERVICE'].set(key, value, is_secret=secret)

    def legacy_jira(self, url='https://acme.atlassian.net', email=JIRA_EMAIL):
        self.setting('JIRA_URL', url)
        self.setting('JIRA_EMAIL', email)
        self.setting('JIRA_API_TOKEN', JIRA_TOKEN, secret=True)

    def legacy_github(self):
        self.setting('GITHUB_API_TOKEN', GITHUB_TOKEN, secret=True)

    def page(self, url, client=None):
        response = (client or self.admin()).get(url)
        self.assertEqual(response.status_code, 200, url)
        return response.get_data(as_text=True)

    def convert_link(self, page, provider):
        return f'href="/config/integrations/new?from_legacy={provider}"' in page

    def selected_provider(self, page):
        found = re.search(r'<option value="(\w+)"\s+selected>', page)
        return found.group(1) if found else None


class JiraPrefillTest(_ConvertCase):

    def test_the_form_is_prefilled_for_jira_cloud_without_the_token(self):
        self.legacy_jira(url='http://Acme.Atlassian.net/')
        page = self.page(f'{FORM}?from_legacy=jira')
        self.assertEqual(self.selected_provider(page), 'jira')
        self.assertIn('value="https://acme.atlassian.net"', page, 'https only, no trailing slash')
        self.assertRegex(page, r'name="username"[^>]*value="legacy-bot@acme\.example"')
        self.assertRegex(page, r'id="jira-edition-cloud" value="cloud" data-connection-edition checked')
        self.assertRegex(page, r'id="jira-auth-basic" value="basic_email_token" data-connection-auth checked')
        self.assertRegex(page, r'name="issues_enabled" value="1" id="issues_enabled" data-connection-issues checked')
        self.assertRegex(page, r'name="name"[^>]*value="acme\.atlassian\.net"')
        self.assertNotIn(JIRA_TOKEN, page)
        self.assertNotRegex(page, r'<input id="secret"[^>]*value=')

    def test_a_login_in_the_old_address_is_not_carried_over(self):
        self.legacy_jira(url='https://bot:hunter2-LEGACY@acme.atlassian.net/jira')
        page = self.page(f'{FORM}?from_legacy=jira')
        self.assertNotIn('hunter2-LEGACY', page)
        self.assertNotIn('bot:', page)
        self.assertIn('value="https://acme.atlassian.net/jira"', page)

    def test_the_issues_box_is_settled_so_the_client_default_does_not_move_it(self):
        self.legacy_jira()
        page = self.page(f'{FORM}?from_legacy=jira')
        self.assertNotIn('data-issues-follow-provider', page)
        plain = self.page(FORM)
        self.assertIn('data-issues-follow-provider', plain, 'a plain new form keeps following the provider')

    def test_without_the_legacy_setting_the_form_is_the_plain_one(self):
        page = self.page(f'{FORM}?from_legacy=jira')
        self.assertEqual(self.selected_provider(page), 'gitlab')
        self.assertIn('data-issues-follow-provider', page)

    def test_a_jira_that_is_not_a_cloud_site_is_prefilled_as_data_center_without_the_token(self):
        # INTG-06 part B: a non-Cloud JIRA_URL converts to a Jira Data Center form (the address with its context path,
        # a personal access token to type; the legacy e-mail and token are not used).
        self.legacy_jira(url='https://bot:hunter2-LEGACY@Jira.Corp.example/jira/')
        page = self.page(f'{FORM}?from_legacy=jira')
        self.assertEqual(self.selected_provider(page), 'jira')
        self.assertIn('value="https://jira.corp.example/jira"', page)
        self.assertRegex(page, r'id="jira-edition-self_hosted" value="self_hosted" data-connection-edition checked')
        self.assertRegex(page, r'id="jira-auth-pat" value="pat" data-connection-auth checked')
        self.assertNotIn('hunter2-LEGACY', page)
        self.assertNotIn(f'value="{JIRA_EMAIL}"', page)
        self.assertNotIn(JIRA_TOKEN, page)
        self.assertNotIn('data-issues-follow-provider', page)


class GithubPrefillTest(_ConvertCase):

    def test_the_form_is_prefilled_for_github_com_with_a_token_kind_and_no_token(self):
        self.legacy_github()
        page = self.page(f'{FORM}?from_legacy=github')
        self.assertEqual(self.selected_provider(page), 'github')
        self.assertRegex(page, r'id="github-edition-cloud" value="cloud" data-connection-edition checked')
        self.assertRegex(page, r'id="github-auth-pat" value="pat" data-connection-auth checked')
        self.assertNotRegex(page, r'id="github-auth-github_app"[^>]*checked')
        self.assertRegex(page, r'name="issues_enabled" value="1" id="issues_enabled" data-connection-issues checked')
        self.assertRegex(page, r'name="scm_enabled" value="1" id="scm_enabled" checked')
        self.assertIn('value="https://github.com"', page)
        self.assertRegex(page, r'name="name"[^>]*value="github\.com"')
        self.assertNotIn('data-issues-follow-provider', page, 'the box is ticked and stays ticked')
        self.assertNotIn(GITHUB_TOKEN, page)
        self.assertNotRegex(page, r'<input id="secret"[^>]*value=')

    def test_without_the_legacy_token_the_form_is_the_plain_one(self):
        page = self.page(f'{FORM}?from_legacy=github')
        self.assertEqual(self.selected_provider(page), 'gitlab')
        self.assertIn('data-issues-follow-provider', page)


class ListTest(_ConvertCase):

    def test_jira_cloud_and_github_rows_offer_the_conversion(self):
        self.legacy_jira()
        self.legacy_github()
        page = self.page('/config/integrations/')
        self.assertIn('data-connection-row="legacy:jira"', page)
        self.assertIn('data-connection-row="legacy:github"', page)
        self.assertTrue(self.convert_link(page, 'jira'))
        self.assertTrue(self.convert_link(page, 'github'))
        self.assertNotIn('arrive with a later release', page)
        self.assertNotIn(JIRA_TOKEN, page)
        self.assertNotIn(GITHUB_TOKEN, page)

    def test_the_gitlab_row_keeps_its_button(self):
        self.setting('GITLAB_URL', 'https://gitlab.legacy.example')
        page = self.page('/config/integrations/')
        self.assertTrue(self.convert_link(page, 'gitlab'))
        self.assertFalse(self.convert_link(page, 'jira'))
        self.assertFalse(self.convert_link(page, 'github'))

    def test_nothing_configured_nothing_to_convert(self):
        page = self.page('/config/integrations/')
        self.assertNotIn('from_legacy=', page)

    def test_a_row_says_that_issues_already_opened_keep_the_old_setting(self):
        self.legacy_jira()
        self.legacy_github()
        page = self.page('/config/integrations/')
        self.assertEqual(page.count('keep using these settings until they are recreated'), 2)

    def test_a_saved_connection_for_the_host_replaces_the_row_and_the_button(self):
        self.legacy_jira()
        self.legacy_github()
        client = self.admin()
        response = self.save_new(client, provider='github', edition='cloud', name='GitHub', web_url='https://github.com',
                                 auth_kind='pat', secret=NEW_GITHUB_TOKEN)
        self.assertEqual(response.status_code, 302)
        response = self.save_new(client, provider='jira', edition='cloud', name='Acme Jira',
                                 web_url='https://acme.atlassian.net', auth_kind='basic_email_token',
                                 username=JIRA_EMAIL, secret=NEW_JIRA_TOKEN, scm_enabled=None)
        self.assertEqual(response.status_code, 302)
        page = self.page('/config/integrations/', client)
        self.assertNotIn('data-connection-row="legacy:jira"', page)
        self.assertNotIn('data-connection-row="legacy:github"', page)
        self.assertNotIn('from_legacy=', page)

    def test_a_jira_that_is_not_a_cloud_site_offers_the_conversion_too(self):
        # INTG-06 part B: Jira Data Center connections exist now; the button is no longer disabled.
        self.legacy_jira(url='https://jira.corp.example')
        page = self.page('/config/integrations/')
        self.assertIn('data-connection-row="legacy:jira"', page)
        self.assertTrue(self.convert_link(page, 'jira'))
        self.assertNotIn('come with a later release', page)
        self.assertNotIn('arrive with a later release', page)

    def test_azure_devops_without_a_known_organization_shows_a_disabled_button_that_says_so(self):
        self.setting('AZURE_DEVOPS_TOKEN', 'ado-LEGACYCONVERT-token', secret=True)
        page = self.page('/config/integrations/')
        self.assertIn('data-connection-row="legacy:azure_devops"', page)
        self.assertNotIn('from_legacy=', page)
        self.assertNotIn('ado-LEGACYCONVERT-token', page)
        row = page.split('data-connection-row="legacy:azure_devops"', 1)[1].split('</tr>', 1)[0]
        self.assertIn('disabled', row)
        self.assertIn('No organization is known', row)
        self.assertIn('A saved connection for this host takes over new issues', row)


class AzureDevOpsConvertTest(_ConvertCase):
    """The legacy `AZURE_DEVOPS_TOKEN` names no organization; the organization is in each issue link's `org/project`
    ref (and in an Azure DevOps project mapping's). Convert is on when exactly one is known."""

    def setUp(self):
        super().setUp()
        self.setting('AZURE_DEVOPS_TOKEN', ADO_TOKEN, secret=True)
        self._next = 920000

    def tearDown(self):
        from models.dashboard import ProjectMapping
        self.db.session.rollback()
        self.db.session.query(ProjectMapping).delete()
        self.db.session.commit()
        super().tearDown()

    def link(self, ref, url=None, *, connection_id=None, tracker_type='azure_devops'):
        from models.dashboard import IssueLink
        self._next += 1
        row = IssueLink(finding_id=self._next, tracker_type=tracker_type, issue_number=str(self._next),
                        tracker_project_ref=ref, status='opened', link_state='linked', issue_url=url,
                        connection_id=connection_id)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def mapping(self, name, ref, tracker_type='azure_devops'):
        from models.dashboard import ProjectMapping
        self.db.session.add(ProjectMapping(product_name=name, gitlab_path=ref or '-', tracker_type=tracker_type,
                                           project_ref=ref))
        self.db.session.commit()

    def row(self, page):
        return page.split('data-connection-row="legacy:azure_devops"', 1)[1].split('</tr>', 1)[0]

    def organizations(self):
        from services.integrations import connections
        self.db.session.expire_all()
        return connections.legacy_azure_devops_organizations()

    # -- which organizations are known

    def test_the_organization_of_a_link_s_ref(self):
        self.link('fabrikam/Payments')
        self.link('Fabrikam/Billing')           # the same organization, written another way
        self.assertEqual(self.organizations(), ['Fabrikam'])        # the spelling that sorts first

    def test_a_bare_ref_names_the_organization_as_the_legacy_adapter_reads_it(self):
        self.link('Payments')
        self.assertEqual(self.organizations(), ['Payments'])

    def test_a_project_mapping_names_one_too(self):
        self.mapping('payments-app', 'contoso/Payments')
        self.mapping('gitlab-one', 'grp/proj', tracker_type='gitlab')       # another tracker's mapping is not counted
        self.assertEqual(self.organizations(), ['contoso'])

    def test_the_address_names_it_when_the_ref_is_empty(self):
        self.link(None, 'https://dev.azure.com/fabrikam/Payments/_workitems/edit/7')
        self.link('', 'https://contoso.visualstudio.com/Payments/_workitems/edit/8')
        self.assertEqual(sorted(self.organizations()), ['contoso', 'fabrikam'])

    def test_the_ref_wins_over_the_address(self):
        self.link('fabrikam/Payments', 'https://dev.azure.com/renamed-org/Payments/_workitems/edit/7')
        self.assertEqual(self.organizations(), ['fabrikam'])

    def test_links_of_a_saved_connection_and_of_other_trackers_are_not_counted(self):
        from models.native import NativeIntegrationConnection
        saved = NativeIntegrationConnection(provider='azure_devops', edition='cloud', name='Other',
                                            web_url='https://dev.azure.com/other', host='dev.azure.com',
                                            auth_kind='basic_pat', enabled=True, scm_enabled=True,
                                            issues_enabled=False)
        self.db.session.add(saved)
        self.db.session.commit()
        self.link('other/Payments', connection_id=saved.id)
        self.link('grp/proj', tracker_type='gitlab')
        self.assertEqual(self.organizations(), [])
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.commit()

    def test_a_ref_that_is_not_an_organization_name_is_left_out(self):
        self.link('bad org/Payments')
        self.link('a' * 80 + '/Payments')
        self.assertEqual(self.organizations(), [])

    # -- the list and the prefill

    def test_exactly_one_organization_enables_the_button(self):
        self.link('fabrikam/Payments')
        page = self.page('/config/integrations/')
        self.assertTrue(self.convert_link(page, 'azure_devops'))
        row = self.row(page)
        self.assertNotIn('disabled', row)
        self.assertNotIn(ADO_TOKEN, page)

    def test_the_form_is_prefilled_for_services_without_the_token(self):
        self.link('fabrikam/Payments')
        page = self.page(f'{FORM}?from_legacy=azure_devops')
        self.assertEqual(self.selected_provider(page), 'azure_devops')
        self.assertRegex(page, r'id="ado-edition-cloud" value="cloud" data-connection-edition checked')
        self.assertRegex(page, r'id="ado-auth-basic_pat" value="basic_pat" data-connection-auth checked')
        self.assertIn('value="https://dev.azure.com/fabrikam"', page)
        self.assertRegex(page, r'name="name"[^>]*value="fabrikam"')
        self.assertRegex(page, r'name="issues_enabled" value="1" id="issues_enabled" data-connection-issues checked')
        self.assertNotRegex(page, r'name="scm_enabled" value="1" id="scm_enabled" checked')
        self.assertNotIn('data-issues-follow-provider', page)
        self.assertNotIn(ADO_TOKEN, page)
        self.assertNotRegex(page, r'<input id="secret"[^>]*value=')

    def test_no_organization_keeps_the_button_off_and_the_form_plain(self):
        page = self.page('/config/integrations/')
        self.assertFalse(self.convert_link(page, 'azure_devops'))
        row = self.row(page)
        self.assertIn('disabled', row)
        self.assertIn('No organization is known', row)
        plain = self.page(f'{FORM}?from_legacy=azure_devops')
        self.assertEqual(self.selected_provider(plain), 'gitlab')
        self.assertIn('data-issues-follow-provider', plain)

    def test_several_organizations_keep_the_button_off_and_name_them(self):
        self.link('fabrikam/Payments')
        self.link('contoso/Billing')
        self.mapping('x', 'zeta/Core')
        page = self.page('/config/integrations/')
        self.assertFalse(self.convert_link(page, 'azure_devops'))
        row = self.row(page)
        self.assertIn('disabled', row)
        self.assertIn('More than one organization is known: contoso, fabrikam, zeta.', row)
        self.assertNotIn('No organization is known', row)
        plain = self.page(f'{FORM}?from_legacy=azure_devops')
        self.assertEqual(self.selected_provider(plain), 'gitlab')

    # -- saving

    def test_a_converted_connection_is_saved_audited_without_a_token_and_the_legacy_row_stays(self):
        self.link('fabrikam/Payments')
        response = self.save_new(provider='azure_devops', edition='cloud', name='fabrikam',
                                 web_url='https://dev.azure.com/fabrikam', auth_kind='basic_pat',
                                 secret=NEW_ADO_TOKEN, scm_enabled=None)
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:1500])
        connection = self.only_connection()
        self.assertEqual((connection.provider, connection.edition, connection.host, connection.auth_kind,
                          connection.scm_enabled, connection.issues_enabled, connection.enabled),
                         ('azure_devops', 'cloud', 'dev.azure.com', 'basic_pat', False, True, True))
        text = ' '.join(row.detail for row in self.audit(connection.id))
        self.assertNotIn(NEW_ADO_TOKEN, text)
        self.assertNotIn(ADO_TOKEN, text)
        self.assertEqual([row.action for row in self.audit(connection.id)][0], 'integration_connection_create')
        page = self.page('/config/integrations/')
        # The legacy row stays, as for Jira and GitHub: the issue already opened has no connection.
        self.assertIn('data-connection-row="legacy:azure_devops"', page)
        self.assertIn('data-legacy-kept="1"', page)
        self.assertFalse(self.convert_link(page, 'azure_devops'))
        self.assertNotIn(NEW_ADO_TOKEN, page)
        self.assertEqual(self.app.config['SETTINGS_SERVICE'].get('AZURE_DEVOPS_TOKEN'), ADO_TOKEN)


class SaveConvertedTest(_ConvertCase):
    """A converted connection is an ordinary new one: the same create, the same audit, the same validation."""

    def test_a_converted_jira_connection_is_saved_and_audited_without_a_token(self):
        self.legacy_jira()
        response = self.save_new(provider='jira', edition='cloud', name='acme.atlassian.net',
                                 web_url='https://acme.atlassian.net', auth_kind='basic_email_token',
                                 username=JIRA_EMAIL, secret=NEW_JIRA_TOKEN, scm_enabled=None)
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:1500])
        connection = self.only_connection()
        self.assertEqual((connection.provider, connection.edition, connection.host, connection.username,
                          connection.scm_enabled, connection.issues_enabled, connection.enabled),
                         ('jira', 'cloud', 'acme.atlassian.net', JIRA_EMAIL, False, True, True))
        audit = self.audit(connection.id)
        self.assertEqual([row.action for row in audit],
                         ['integration_connection_create', 'integration_connection_secret_set'])
        text = ' '.join(row.detail for row in audit)
        self.assertNotIn(NEW_JIRA_TOKEN, text)
        self.assertNotIn(JIRA_TOKEN, text)
        self.assertIn('***', text)
        page = self.page(f'/config/integrations/{connection.id}/edit')
        self.assertNotIn(NEW_JIRA_TOKEN, page)
        self.assertNotIn(JIRA_TOKEN, page)

    def test_a_converted_github_connection_is_saved_and_audited_without_a_token(self):
        self.legacy_github()
        response = self.save_new(provider='github', edition='cloud', name='github.com', web_url='https://github.com',
                                 auth_kind='pat', secret=NEW_GITHUB_TOKEN)
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:1500])
        connection = self.only_connection()
        self.assertEqual((connection.provider, connection.edition, connection.host, connection.auth_kind,
                          connection.scm_enabled, connection.issues_enabled),
                         ('github', 'cloud', 'github.com', 'pat', True, True))
        text = ' '.join(row.detail for row in self.audit(connection.id))
        self.assertNotIn(NEW_GITHUB_TOKEN, text)
        self.assertNotIn(GITHUB_TOKEN, text)
        self.assertEqual([row.action for row in self.audit(connection.id)][0], 'integration_connection_create')

    def test_the_token_is_still_required_after_a_conversion(self):
        self.legacy_jira()
        response = self.save_new(provider='jira', edition='cloud', name='acme.atlassian.net',
                                 web_url='https://acme.atlassian.net', auth_kind='basic_email_token',
                                 username=JIRA_EMAIL, secret=None, scm_enabled=None)
        self.assertEqual(response.status_code, 400)
        self.assertIn('Enter the credential', response.get_data(as_text=True))
        from models.native import NativeIntegrationConnection
        self.assertEqual(self.db.session.query(NativeIntegrationConnection).count(), 0)

    def test_the_legacy_settings_stay_in_place_after_saving(self):
        self.legacy_jira()
        self.legacy_github()
        settings = self.app.config['SETTINGS_SERVICE']
        self.save_new(provider='github', edition='cloud', name='github.com', web_url='https://github.com',
                      auth_kind='pat', secret=NEW_GITHUB_TOKEN)
        self.save_new(provider='jira', edition='cloud', name='acme.atlassian.net',
                      web_url='https://acme.atlassian.net', auth_kind='basic_email_token', username=JIRA_EMAIL,
                      secret=NEW_JIRA_TOKEN, scm_enabled=None)
        self.assertEqual(settings.get('GITHUB_API_TOKEN'), GITHUB_TOKEN)
        self.assertEqual(settings.get('JIRA_API_TOKEN'), JIRA_TOKEN)
        self.assertEqual(settings.get('JIRA_URL'), 'https://acme.atlassian.net')


class LegacyLinksTest(_ConvertCase):
    """`issue_link.connection_id` NULL means the legacy transport; converting changes neither the rows nor the rule."""

    def link(self, finding_id, tracker_type, ref, number):
        from models.dashboard import IssueLink
        row = IssueLink(finding_id=finding_id, tracker_type=tracker_type, issue_number=number, tracker_project_ref=ref,
                        status='opened', link_state='linked', issue_url=f'https://example.test/{number}')
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def test_existing_links_keep_connection_id_null_and_the_legacy_adapter(self):
        from models.dashboard import IssueLink
        from services.issue_tracker import registry
        self.legacy_jira()
        self.legacy_github()
        jira_link = self.link(910001, 'jira', 'SEC', 'SEC-1')
        github_link = self.link(910002, 'github', 'o/r', '7')
        client = self.admin()
        self.assertEqual(self.save_new(client, provider='github', edition='cloud', name='github.com',
                                       web_url='https://github.com', auth_kind='pat',
                                       secret=NEW_GITHUB_TOKEN).status_code, 302)
        self.assertEqual(self.save_new(client, provider='jira', edition='cloud', name='acme.atlassian.net',
                                       web_url='https://acme.atlassian.net', auth_kind='basic_email_token',
                                       username=JIRA_EMAIL, secret=NEW_JIRA_TOKEN, scm_enabled=None).status_code, 302)
        self.db.session.expire_all()
        for row_id in (jira_link, github_link):
            row = self.db.session.get(IssueLink, row_id)
            self.assertIsNone(row.connection_id)
            tracker = registry.get_tracker(row.tracker_type, registry.link_connection_id(row))
            self.assertTrue(tracker.connection.legacy, row.tracker_type)
            self.assertIsNone(tracker.connection_id)
        saved = {c.provider: c for c in self._saved()}
        # A new link can name the saved connection.
        for provider in ('jira', 'github'):
            tracker = registry.get_tracker(provider, saved[provider].id)
            self.assertFalse(tracker.connection.legacy, provider)
            self.assertEqual(tracker.connection_id, saved[provider].id)

    def _saved(self):
        from models.native import NativeIntegrationConnection
        return self.db.session.query(NativeIntegrationConnection).all()


class AccessTest(_ConvertCase):

    def test_the_conversion_is_the_admins(self):
        self.legacy_jira()
        self.legacy_github()
        for user_id in ('intg03b-secadmin', 'intg03b-dev'):
            client = self.client_as(user_id)
            for url in (f'{FORM}?from_legacy=jira', f'{FORM}?from_legacy=github', f'{FORM}?from_legacy=azure_devops',
                        '/config/integrations/'):
                with self.subTest(user=user_id, url=url):
                    response = client.get(url)
                    self.assertEqual(response.status_code, 302)
                    self.assertTrue(response.headers['Location'].endswith('/'), response.headers['Location'])
        from models.native import NativeIntegrationConnection
        self.assertEqual(self.db.session.query(NativeIntegrationConnection).count(), 0)


if __name__ == '__main__':
    unittest.main()
