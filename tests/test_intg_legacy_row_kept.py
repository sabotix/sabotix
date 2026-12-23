"""INTG-05 follow-up: a replaced legacy row stays on Settings > Integrations while older issues still use it.

Once a saved connection takes the host of a legacy settings connection (GitLab `GITLAB_URL`, GitHub
`GITHUB_API_TOKEN`, Jira `JIRA_*`, Azure DevOps `AZURE_DEVOPS_TOKEN`), the virtual row leaves the list. Issue links
opened before the conversion have `issue_link.connection_id` NULL and keep syncing through the legacy settings, so an
administrator who no longer sees the row could delete the settings and break them without knowing.

- A replaced row stays on the list, muted, while any `issue_link` with `connection_id` NULL of its tracker type exists,
  with a chip "Used by N older issues", a one-line note and no Convert button. With no such link it stays hidden.
- A row no saved connection replaced is unchanged (the Convert button, no chip).
- The counts come from the one grouped `issue_link` query the page already ran (no second query on the list).
- The Legacy settings card (it replaced the SCM Integration tab's notes, INTG-SCM-TAB-RETIRE-01 part D) shows "Used by
  N older issues" on the key the older issues read (`GITLAB_URL`, `GITHUB_API_TOKEN`, `JIRA_API_TOKEN`,
  `AZURE_DEVOPS_TOKEN`), only in the replaced-and-used case.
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
from tests import sql_counter

LIST = '/config/integrations/'
GITHUB_TOKEN = 'github_pat_ROWKEPT_0123456789abcdef'
NEW_GITHUB_TOKEN = 'github_pat_ROWKEPT_NEW_0123456789abcdef'
JIRA_TOKEN = 'ATATT3xFfGF0ROWKEPTJIRATOKEN0000000000000aaaa'
NEW_JIRA_TOKEN = 'ATATT3xFfGF0ROWKEPTNEWJIRA00000000000000bbbb'
JIRA_EMAIL = 'row-kept@acme.example'
KEPT = 'data-legacy-kept="'


class _Case(base._PageCase):

    _next_finding = 880000

    def setting(self, key, value, secret=False):
        self.app.config['SETTINGS_SERVICE'].set(key, value, is_secret=secret)

    def links(self, tracker_type, count, connection_id=None):
        from models import IssueLink
        for _ in range(count):
            type(self)._next_finding += 1
            self.db.session.add(IssueLink(finding_id=self._next_finding, tracker_type=tracker_type,
                                          connection_id=connection_id))
        self.db.session.commit()

    def page(self, url, client=None):
        response = (client or self.admin()).get(url)
        self.assertEqual(response.status_code, 200, url)
        return response.get_data(as_text=True)

    def row(self, page, key):
        """The table row of a connection key, or None."""
        marker = f'data-connection-row="{key}"'
        if marker not in page:
            return None
        return page.split(marker, 1)[1].split('</tr>', 1)[0]

    def legacy_gitlab(self):
        self.setting('GITLAB_URL', 'https://gitlab.legacy.example/')
        self.setting('GITLAB_API_TOKEN', base.LEGACY_TOKEN, secret=True)

    def legacy_github(self):
        self.setting('GITHUB_API_TOKEN', GITHUB_TOKEN, secret=True)

    def legacy_jira(self):
        self.setting('JIRA_URL', 'https://acme.atlassian.net')
        self.setting('JIRA_EMAIL', JIRA_EMAIL)
        self.setting('JIRA_API_TOKEN', JIRA_TOKEN, secret=True)

    def replace_gitlab(self):
        response = self.save_new(web_url='https://gitlab.legacy.example', name='Legacy host, saved')
        self.assertEqual(response.status_code, 302)

    def replace_github(self):
        response = self.save_new(provider='github', edition='cloud', name='GitHub', web_url='https://github.com',
                                 auth_kind='pat', secret=NEW_GITHUB_TOKEN)
        self.assertEqual(response.status_code, 302)

    def replace_jira(self):
        response = self.save_new(provider='jira', edition='cloud', name='Acme Jira',
                                 web_url='https://acme.atlassian.net', auth_kind='basic_email_token',
                                 username=JIRA_EMAIL, secret=NEW_JIRA_TOKEN, scm_enabled=None)
        self.assertEqual(response.status_code, 302)


class ListTest(_Case):

    def test_a_replaced_row_with_older_links_stays_with_its_count_and_no_convert_button(self):
        self.legacy_gitlab()
        self.legacy_github()
        self.replace_gitlab()
        self.replace_github()
        self.links('gitlab', 3)
        self.links('github', 1)
        page = self.page(LIST)
        gitlab = self.row(page, 'legacy:gitlab')
        github = self.row(page, 'legacy:github')
        self.assertIsNotNone(gitlab)
        self.assertIsNotNone(github)
        self.assertIn(f'{KEPT}3"', page.split('data-connection-row="legacy:gitlab"', 1)[1][:200])
        self.assertIn('Used by 3 older issues', gitlab)
        self.assertIn('Used by 1 older issue', github)
        self.assertNotIn('Used by 1 older issues', github, 'singular form')
        self.assertIn('GitLab (legacy settings)', gitlab)
        for row in (gitlab, github):
            self.assertIn('stay in use by these issues, closed ones included', row)
            self.assertIn('a closed issue is reopened if its finding becomes active again', row)
            self.assertNotIn('recreated or closed', row, 'closing an issue does not end the need (part C)')
            self.assertIn('do not remove them yet', row.lower())
            self.assertNotIn('from_legacy=', row, 'a saved connection exists: no Convert button')
            self.assertNotIn('Convert to a connection', row)
        self.assertNotIn('data-status-band="integrations-legacy"', page, 'the GitLab band only offers a conversion')
        self.assertNotIn(base.LEGACY_TOKEN, page)
        self.assertNotIn(GITHUB_TOKEN, page)

    def test_the_count_is_per_tracker_type_and_named_links_do_not_count(self):
        self.legacy_gitlab()
        self.legacy_github()
        self.legacy_jira()
        self.replace_gitlab()
        self.replace_github()
        self.replace_jira()
        from models.native import NativeIntegrationConnection
        github_id = self.db.session.query(NativeIntegrationConnection).filter_by(provider='github').one().id
        self.links('github', 4, connection_id=github_id)      # opened through the saved connection: not older
        self.links('jira', 2)
        page = self.page(LIST)
        self.assertIsNone(self.row(page, 'legacy:gitlab'), 'no older GitLab issue: hidden')
        self.assertIsNone(self.row(page, 'legacy:github'), 'its links all name the saved connection: hidden')
        jira = self.row(page, 'legacy:jira')
        self.assertIsNotNone(jira)
        self.assertIn('Used by 2 older issues', jira)

    def test_a_replaced_row_without_older_links_stays_hidden(self):
        self.legacy_gitlab()
        self.legacy_github()
        self.replace_gitlab()
        self.replace_github()
        page = self.page(LIST)
        self.assertIsNone(self.row(page, 'legacy:gitlab'))
        self.assertIsNone(self.row(page, 'legacy:github'))
        self.assertNotIn(KEPT, page)
        self.assertNotIn('Used by', page)
        self.assertNotIn('These settings stay in use', page)

    def test_links_of_another_tracker_type_do_not_keep_the_row(self):
        self.legacy_github()
        self.replace_github()
        self.links('jira', 2)
        self.links('gitlab', 1)
        self.assertIsNone(self.row(self.page(LIST), 'legacy:github'))

    def test_a_row_no_saved_connection_replaced_is_unchanged(self):
        self.legacy_github()
        self.legacy_jira()
        self.links('github', 2)
        self.links('jira', 2)
        page = self.page(LIST)
        for provider in ('github', 'jira'):
            row = self.row(page, f'legacy:{provider}')
            self.assertIn(f'href="/config/integrations/new?from_legacy={provider}"', row)
            self.assertNotIn('older issue', row)
        self.assertNotIn(KEPT, page)
        self.assertNotIn('Used by', page)

    def test_the_kept_row_counts_as_legacy_in_the_header_and_in_the_usage_card(self):
        self.legacy_github()
        self.replace_github()
        self.links('github', 2)
        page = self.page(LIST)
        self.assertIn('1 saved · 1 legacy', page)
        usage = page.split('data-usage="legacy:github"', 1)[1].split('</tr>', 1)[0]
        self.assertEqual(re.findall(r'<td>(.*?)</td>', usage, re.S)[-1].strip(), '2')

    def test_a_kept_row_names_the_connection_that_replaced_it(self):
        self.legacy_github()
        self.replace_github()
        self.links('github', 1)
        row = self.row(self.page(LIST), 'legacy:github')
        connection = self.only_connection()
        self.assertIn(f'/config/integrations/{connection.id}/edit', row)

    def test_the_counts_come_from_one_issue_link_query(self):
        self.legacy_gitlab()
        self.legacy_github()
        self.legacy_jira()
        self.replace_gitlab()
        self.replace_github()
        self.replace_jira()
        self.links('gitlab', 1)
        self.links('github', 1)
        self.links('jira', 1)
        client = self.admin()
        with sql_counter.statements(self.db.engine) as statements:
            page = client.get(LIST).get_data(as_text=True)
        for provider in ('gitlab', 'github', 'jira'):
            self.assertIsNotNone(self.row(page, f'legacy:{provider}'))
        on_links = [s for s in statements if 'FROM issue_link' in s]
        self.assertEqual(len(on_links), 1, on_links)

    def test_the_list_is_the_administrators(self):
        self.legacy_github()
        self.replace_github()
        self.links('github', 1)
        for user_id in ('intg03b-secadmin', 'intg03b-dev'):
            response = self.client_as(user_id).get(LIST)
            self.assertNotEqual(response.status_code, 200, user_id)
            self.assertNotIn('older issue', response.get_data(as_text=True))


class LegacyCardKeptTest(_Case):
    """The SCM Integration tab's "older issues still use this setting" notes are the Legacy settings card's "Used by N
    older issues" chips now (INTG-SCM-TAB-RETIRE-01 part D): next to the key those issues read, nowhere else."""

    def card_row(self, page, key):
        marker = f'data-legacy-setting="{key}"'
        self.assertIn(marker, page, key)
        return page.split(marker, 1)[1].split('</tr>', 1)[0]

    def test_the_count_is_next_to_the_key_the_older_issues_read(self):
        self.legacy_gitlab()
        self.legacy_github()
        self.legacy_jira()
        self.replace_gitlab()
        self.replace_github()
        self.replace_jira()
        self.links('gitlab', 1)
        self.links('github', 2)
        self.links('jira', 3)
        page = self.page(LIST)
        for key, count in (('GITLAB_URL', 1), ('GITHUB_API_TOKEN', 2), ('JIRA_API_TOKEN', 3)):
            with self.subTest(key=key):
                self.assertIn(f'Used by {count} older issue', self.card_row(page, key))
        self.assertNotIn('Used by', self.card_row(page, 'GITLAB_API_TOKEN'),
                         'the token is not what older GitLab issues read once a connection has the host')

    def test_no_count_without_older_links(self):
        self.legacy_github()
        self.replace_github()
        row = self.card_row(self.page(LIST), 'GITHUB_API_TOKEN')
        self.assertNotIn('Used by', row)
        self.assertIn('data-legacy-state="replaced"', page_row_open(self.page(LIST), 'GITHUB_API_TOKEN'))

    def test_no_count_when_the_legacy_row_is_not_replaced(self):
        self.legacy_github()
        self.links('github', 2)
        self.assertNotIn('Used by', self.card_row(self.page(LIST), 'GITHUB_API_TOKEN'))

    def test_a_security_administrator_does_not_get_the_card(self):
        self.legacy_github()
        self.replace_github()
        self.links('github', 2)
        response = self.client_as('intg03b-secadmin').get(LIST)
        self.assertNotEqual(response.status_code, 200)
        self.assertNotIn(b'data-legacy-settings', response.data)


def page_row_open(page, key):
    """The opening tag of a Legacy settings card row."""
    return page.split(f'<tr data-legacy-setting="{key}"', 1)[1].split('>', 1)[0]


class TemplateRulesTest(unittest.TestCase):

    def test_no_raw_hex_colour_in_the_list_template(self):
        text = (base.ROOT / 'templates/config/integration_connections.html').read_text()
        self.assertEqual(re.findall(r'#[0-9a-fA-F]{3,8}\b(?![^<]*>)', text.replace('&#', '')), [])


if __name__ == '__main__':
    unittest.main()
