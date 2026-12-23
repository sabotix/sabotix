"""INTG-08 K31: the Jira band for a Project whose repositories are on Bitbucket (plan §3.10).

Bitbucket opens no issues, so a Project whose environments' repository addresses sit on a Bitbucket connection and that
has no issue-tracker binding gets an info band in the Issue tracker section of Project Settings: bind a Jira connection
for issues. When exactly one active Jira connection exists it is preselected in the binding form; with none, or with two,
nothing is preselected (the form then starts on a blank "Choose a connection" row).

- Shown: a Bitbucket address, no binding; for the owner (editable form) and for a maintainer (read only).
- Not shown: the Project is bound, the address is on another provider's connection, no address is on Bitbucket, or the
  Bitbucket connection has no environment.
- The band reads the capability table (`registry.capabilities_of`): a provider with no issue adapter.
"""
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.intg05_support import BindingCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
BAND = 'data-status-band="bitbucket-jira"'
BAND_TEXT = 'repositories are on Bitbucket, which does not open issues. Bind a Jira connection for issues.'


class BandCase(BindingCase):

    def point_environment_at(self, address):
        from models.native import NativeEnvironment
        self.db.session.get(NativeEnvironment, self.environment_id).source_code_management_uri = address
        self.db.session.commit()

    def bitbucket(self, **kw):
        values = dict(name='Company Bitbucket', host='bitbucket.org', provider='bitbucket', edition='cloud',
                      auth_kind='bitbucket_api_token', issues=False)
        values.update(kw)
        return self.make_connection(**values)

    def jira(self, name='Acme Jira', host='acme.atlassian.net', **kw):
        values = dict(name=name, host=host, provider='jira', edition='cloud', auth_kind='basic_email_token')
        values.update(kw)
        return self.make_connection(**values)

    def on_bitbucket(self):
        self.bitbucket()
        self.point_environment_at('https://bitbucket.org/octo-corp/payments-api')

    def page(self, who='sec_admin'):
        response = self.client_for(self.people[who]).get(f'/project/{self.project_id}')
        self.assertEqual(response.status_code, 200, who)
        return response.get_data(as_text=True)

    def section(self, who='sec_admin'):
        page = self.page(who)
        start = page.index('data-issue-binding-section')
        end = page.index('id="issueBindingForm"') if 'id="issueBindingForm"' in page else start + 60000
        return page[start:end]

    def connection_select(self, who='sec_admin'):
        section = self.section(who)
        start = section.index('data-binding-connection')
        return section[start:section.index('</select>', start)]

    def selected_values(self):
        select = self.connection_select()
        return re.findall(r'<option value="([^"]*)"[^>]*\sselected', select)


class BandShownTest(BandCase):

    def test_shown_for_a_bitbucket_address_without_a_binding(self):
        self.on_bitbucket()
        section = self.section()
        self.assertIn(BAND, section)
        self.assertIn(BAND_TEXT, section)

    def test_shown_read_only_for_a_maintainer_too(self):
        self.on_bitbucket()
        section = self.section('maintainer')
        self.assertIn(BAND, section)
        self.assertIn(BAND_TEXT, section)

    def test_data_center_address_with_a_context_path(self):
        self.bitbucket(name='DC', host='bitbucket.corp.example', edition='self_hosted',
                       auth_kind='bitbucket_http_token')
        self.point_environment_at('https://bitbucket.corp.example/bitbucket/scm/PAY/payments-api.git')
        self.assertIn(BAND, self.section())

    def test_the_band_reads_the_capability_table(self):
        from services.issue_tracker import registry
        self.assertEqual(registry.capabilities_of('bitbucket'), frozenset())
        from services import issue_binding_service as bindings
        self.on_bitbucket()
        self.assertTrue(bindings.bitbucket_without_issues(self.project_id))


class BandNotShownTest(BandCase):

    def test_not_shown_when_the_project_is_bound(self):
        self.on_bitbucket()
        self.bind('SEC', connection=self.jira())
        self.assertNotIn(BAND, self.section())

    def test_not_shown_on_another_provider(self):
        # The default environment address is on the GitLab connection; a GitHub connection is the other case.
        self.bitbucket()
        self.assertNotIn(BAND, self.section())
        self.make_connection(name='GitHub', host='github.com', provider='github', edition='cloud',
                             auth_kind='pat')
        self.point_environment_at('https://github.com/octo-corp/payments-api')
        self.assertNotIn(BAND, self.section())

    def test_not_shown_without_a_bitbucket_address(self):
        self.bitbucket()
        self.point_environment_at('https://elsewhere.example/octo-corp/payments-api')
        self.assertNotIn(BAND, self.section())
        self.point_environment_at(None)
        self.assertNotIn(BAND, self.section())

    def test_not_shown_when_no_connection_has_the_address_host(self):
        self.point_environment_at('https://bitbucket.org/octo-corp/payments-api')
        self.assertNotIn(BAND, self.section())

    def test_a_bound_project_shows_no_band_to_a_maintainer_either(self):
        self.on_bitbucket()
        self.bind('SEC', connection=self.jira())
        self.assertNotIn(BAND, self.section('maintainer'))


class PreselectTest(BandCase):

    def test_exactly_one_active_jira_connection_is_preselected(self):
        self.on_bitbucket()
        jira = self.jira()
        self.assertEqual(self.selected_values(), [str(jira.id)])

    def test_a_disabled_or_issueless_jira_connection_does_not_count(self):
        self.on_bitbucket()
        self.jira(name='Old Jira', host='old.atlassian.net', enabled=False)
        self.jira(name='SCM only Jira', host='scm.atlassian.net', issues=False)
        active = self.jira()
        self.assertEqual(self.selected_values(), [str(active.id)])

    def test_zero_jira_connections_preselect_nothing(self):
        self.on_bitbucket()
        self.assertEqual(self.selected_values(), [''])
        self.assertIn('Choose a connection', self.connection_select())

    def test_two_jira_connections_preselect_nothing(self):
        self.on_bitbucket()
        self.jira()
        self.jira(name='Other Jira', host='other.atlassian.net')
        self.assertEqual(self.selected_values(), [''])
        self.assertIn('Choose a connection', self.connection_select())

    def test_no_blank_row_and_no_change_without_the_band(self):
        # A Project that is not on Bitbucket keeps today's behaviour: the first selectable connection is selected.
        self.jira(name='Zed Jira')      # connections list by name: the GitLab one comes first
        self.assertEqual(self.selected_values(), [str(self.connection.id)])
        self.assertNotIn('Choose a connection', self.connection_select())

    def test_the_form_of_a_failed_save_is_kept(self):
        # A posted connection wins over the preselect: the section drawn again after "Choose a connection."
        self.on_bitbucket()
        jira = self.jira()
        from routes.issue_bindings import section_context
        section = section_context(self.project_id, self.people['sec_admin'],
                                  form={'connection_id': str(self.connection.id), 'target_ref': '', 'enabled': True,
                                        'labels': ''})
        self.assertEqual(section['form']['connection_id'], str(self.connection.id))
        self.assertTrue(section['bitbucket_band'])
        self.assertNotEqual(str(jira.id), section['form']['connection_id'])


class MarkupTest(BandCase):

    def test_markup_rules(self):
        source = (ROOT / 'templates' / 'projects' / '_issue_tracker_binding.html').read_text()
        self.assertNotRegex(source, r'#[0-9a-fA-F]{3,6}\b')
        self.assertNotIn('<script', source)

    def test_the_band_is_the_shared_status_band_macro(self):
        self.on_bitbucket()
        section = self.section()
        band = section[section.index(BAND) - 200:section.index(BAND) + 700]
        self.assertIn('status-band status-band-info', band)
        self.assertIn('role="status"', band)

    def test_the_icon_exists_in_the_sprite(self):
        sprite = (ROOT / 'static' / 'icons' / 'lucide.svg').read_text()
        self.assertIn('id="info"', sprite)

    def test_the_i18n_lint_is_clean(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import i18n_lint
        self.assertEqual(i18n_lint.lint_files([ROOT / 'templates' / 'projects' / '_issue_tracker_binding.html']), [])


if __name__ == '__main__':
    unittest.main()
