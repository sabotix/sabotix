"""ISSUE-AUTOBIND-01 part A: Project Settings › Issue tracker shows the layer, the target and the problem, and its Check
reads the automatic target without storing anything (plan §3.3, §4.4, §4.5; mock §1).

- The chip and the first block per state: automatic (switch on), switched off (the target it would get), no target with
  the problem sentence, a Project's own row.
- Owner, admin and sec_admin get the Check button and the folded form; a maintainer reads the same text without a form;
  a developer has no Settings window.
- Check posts the form, shows the result panel, and writes nothing: no binding, no validation stamp, no audit row.
"""
import html
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.integrations.recorder import Answer  # noqa: E402
from tests.intg05_support import CONNECTION_TOKEN, gitlab_project  # noqa: E402
from tests.issue_autobind_support import ADDRESS, PageCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JSON = {'Accept': 'application/json'}


class Pages(PageCase):

    def page(self, who):
        response = self.client_for(self.people[who]).get(f'/project/{self.project_id}')
        self.assertEqual(response.status_code, 200, who)
        return html.unescape(response.get_data(as_text=True))

    def section(self, who):
        page = self.page(who)
        start = page.index('data-issue-binding-section')
        end = page.index('id="issueBindingForm"') if 'id="issueBindingForm"' in page else len(page)
        return page[start:end]

    def chip(self, section):
        title = section[:section.index('</h6>')]
        return re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', title)).strip()


class StatesTest(Pages):

    def test_automatic_from_the_repository_address(self):
        for who in ('owner', 'sec_admin', 'admin'):
            section = self.section(who)
            self.assertIn('Automatic from the repository address', self.chip(section), who)
            self.assertIn('data-resolved-target', section, who)
            self.assertIn('data-resolved-layer="automatic"', section, who)
            self.assertRegex(section, r'data-resolved-ref>grp/app</code>', who)
            self.assertIn('gitlab.example.com', section, who)
            self.assertRegex(section, r'data-resolved-address>' + re.escape(ADDRESS) + '</code>', who)
            self.assertIn('Where new issues go', section, who)
            self.assertIn('connection "Company GitLab" (Issues on)', section, who)
            self.assertIn('GitLab issues are opened confidential', section, who)
            self.assertNotIn('Not bound', section, who)

    def test_the_owner_s_form_is_folded_under_a_line_and_check_posts_the_form(self):
        page = self.page('owner')
        self.assertIn('data-binding-fold', page)
        self.assertIn('Choose a different target for this project', page)
        self.assertNotRegex(page, r'data-binding-fold[^>]*\sopen')
        check = re.search(r'<button[^>]*data-binding-action="check-automatic"[^>]*>', page).group(0)
        self.assertIn('form="issueBindingForm"', check)
        self.assertIn(f'/project/{self.project_id}/issue-tracker/check-automatic', check)
        # The picker stays in the page (the folded block is still the form's), bound to the separate form. Part D: the
        # owner chooses from the repository and the approved list; the connection and target fields are admin's.
        tag = re.search(r'<[^>]*name="binding_pick"[^>]*>', page).group(0)
        self.assertIn('form="issueBindingForm"', tag)
        self.assertNotIn('name="binding_target_ref"', page)
        full = self.page('sec_admin')
        self.assertIn('form="issueBindingForm"', re.search(r'<[^>]*name="binding_target_ref"[^>]*>', full).group(0))

    def test_a_maintainer_reads_the_same_text_without_a_form_or_a_check(self):
        section = self.section('maintainer')
        self.assertIn('Automatic from the repository address', self.chip(section))
        self.assertRegex(section, r'data-resolved-ref>grp/app</code>')
        page = self.page('maintainer')
        self.assertNotIn('check-automatic', page)
        self.assertNotIn('name="binding_target_ref"', page)
        self.assertNotIn('id="issueBindingForm"', page)

    def test_a_developer_has_no_settings_window(self):
        self.assertNotIn('data-issue-binding-section', self.page('developer'))

    def test_switched_off_says_what_it_would_do_and_where_to_turn_it_on(self):
        self.auto(False)
        for who in ('owner', 'admin', 'sec_admin'):
            section = self.section(who)
            self.assertIn('No target', self.chip(section), who)
            self.assertNotIn('data-resolved-target', section, who)
            self.assertIn('data-resolved-problem="switched_off"', section, who)
            self.assertIn('Automatic targets are off.', section, who)
            self.assertIn('would go to gitlab.example.com › grp/app', section, who)
            self.assertNotIn('check-automatic', section, 'no Check button while there is no target in use')
        link = '/config/connected-features#automatic-issues'
        self.assertIn(link, self.section('admin'))
        self.assertIn(link, self.section('sec_admin'))
        self.assertNotIn(link, self.section('owner'), 'only admin and sec_admin may turn the switch on')
        # Part B: the rollout preview is offered next to the switch, to the same two roles.
        preview = '/config/issue-targets'
        self.assertIn(preview, self.section('admin'))
        self.assertIn('Preview the targets before turning this on', self.section('sec_admin'))
        self.assertNotIn(preview, self.section('owner'))
        self.assertNotIn('data-binding-fold open', self.page('owner'))

    def test_no_target_says_the_problem(self):
        cases = {
            'no_repository_address': ("None of this project's environments has a repository address.", None),
            'host_without_connection': ("The repository's host has no saved connection in Integrations › "
                                        'Connections.', 'https://elsewhere.example.org/grp/app'),
            'address_not_a_target': ('The repository address does not name a project path.',
                                     'https://gitlab.example.com/'),
        }
        for code, (sentence, address) in cases.items():
            self.address(address)
            for who in ('owner', 'maintainer'):
                section = self.section(who)
                self.assertIn('No target', self.chip(section), (code, who))
                self.assertIn(f'data-resolved-problem="{code}"', section, (code, who))
                self.assertIn(sentence, section, (code, who))
                self.assertNotIn('data-resolved-target', section, (code, who))

    def test_issues_off_and_a_disabled_connection(self):
        self.connection.issues_enabled = False
        self.db.session.commit()
        self.assertIn("Issues are off for the connection of the repository's host.", self.section('owner'))
        self.connection.issues_enabled = True
        self.connection.enabled = False
        self.db.session.commit()
        self.assertIn("The connection for the repository's host is disabled.", self.section('owner'))

    def test_two_repositories_are_listed_for_a_person_to_choose(self):
        self.add_environment('https://gitlab.example.com/grp/other')
        section = self.section('owner')
        self.assertIn('data-resolved-problem="ambiguous_addresses"', section)
        self.assertIn("The project's environments name different repositories; bind one.", section)
        candidates = section[section.index('data-resolved-candidates'):]
        self.assertIn(ADDRESS, candidates)
        self.assertIn('https://gitlab.example.com/grp/other', candidates)

    def test_a_project_row_is_the_choice_made_here(self):
        self.bind('chosen/here')
        section = self.section('owner')
        self.assertNotIn('data-resolved-target', section)
        self.assertNotIn('Automatic from the repository address', self.chip(section))
        self.assertIn('Not validated', self.chip(section))
        self.assertNotIn('data-binding-fold', section)
        self.assertIn('chosen/here', self.page('owner'))

    def test_a_credential_never_reaches_the_page(self):
        page = self.page('owner')
        self.assertNotIn(CONNECTION_TOKEN, page)
        self.assertNotIn('glpat-test-token', page)

    def test_markup_rules(self):
        source = (ROOT / 'templates' / 'projects' / '_issue_tracker_binding.html').read_text()
        self.assertNotIn('<script', source)
        self.assertNotRegex(source, r'\son[a-z]+=')
        self.assertNotRegex(source, r'#[0-9a-fA-F]{3,6}\b')

    def test_the_i18n_lint_is_clean(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import i18n_lint
        files = [ROOT / 'templates' / 'projects' / '_issue_tracker_binding.html', ROOT / 'templates' / 'finding.html']
        self.assertEqual(i18n_lint.lint_files(files), [])


class CheckTest(Pages):

    def post(self, who, **form):
        data = {'binding_connection_id': str(self.connection.id), 'binding_target_ref': 'ignored/by-check',
                'binding_enabled': '1'}
        data.update(form)
        return self.client_for(self.people[who]).post(
            f'/project/{self.project_id}/issue-tracker/check-automatic', data=data, headers=JSON)

    def audit_count(self):
        from models import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).count()

    def test_check_reads_the_automatic_target_and_shows_the_panel_and_stores_nothing(self):
        self.answer_project(gitlab_project())
        audits = self.audit_count()
        response = self.post('owner')
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertTrue(body['ok'])
        self.assertIn('data-binding-validation="ok"', body['html'])
        self.assertIn('The target exists and takes issues.', body['html'])
        # The result sits with the resolved target, above the folded form; the form stays folded.
        self.assertLess(body['html'].index('data-binding-validation'), body['html'].index('data-binding-fold'))
        self.assertIn('data-resolved-target', body['html'])
        self.assertEqual(self.rec.paths(), [('GET', '/api/v4/projects/grp%2Fapp')])
        self.assertEqual(self.rec.writes(), [], 'Check only reads')
        self.assertIsNone(self.binding(), 'no binding row')
        self.assertEqual(self.binding_audits(), [])
        self.assertEqual(self.audit_count(), audits, 'no audit row')

    def test_the_target_checked_is_the_resolved_one_not_the_form_s(self):
        self.answer_project(gitlab_project())
        self.post('owner', binding_target_ref='someone/elses-project')
        paths = [path for _method, path in self.rec.paths()]
        self.assertEqual(paths, ['/api/v4/projects/grp%2Fapp'])

    def test_check_works_while_the_switch_is_off(self):
        self.auto(False)
        self.answer_project(gitlab_project())
        response = self.post('admin')
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()['ok'])
        self.assertIsNone(self.binding())

    def test_a_target_the_tracker_does_not_have_is_said_without_its_words(self):
        self.answer_project(Answer(404, {'message': '404 Project Not Found'}))
        response = self.post('owner')
        body = response.get_json()
        self.assertFalse(body['ok'])
        self.assertIn('data-binding-validation="target_missing"', body['html'])
        self.assertNotIn('404 Project Not Found', body['html'])
        self.assertIsNone(self.binding())
        self.assertEqual(self.binding_audits(), [])

    def test_no_automatic_target_is_a_409_with_the_reason_and_no_request(self):
        self.address(None)
        response = self.post('owner')
        self.assertEqual(response.status_code, 409)
        body = response.get_json()
        self.assertFalse(body['ok'])
        self.assertIn("None of this project's environments has a repository address.", body['message'])
        self.assertEqual(self.rec.calls, [])

    def test_a_project_with_its_own_target_has_no_automatic_one_to_check(self):
        self.bind('chosen/here')
        response = self.post('owner')
        self.assertEqual(response.status_code, 409)
        self.assertIn('has a target of its own', response.get_json()['message'])
        self.assertEqual(self.rec.calls, [])

    def test_who_may_check(self):
        for who in ('maintainer', 'developer'):
            response = self.post(who)
            self.assertEqual(response.status_code, 302, who)
        self.assertEqual(self.rec.calls, [])
        for who in ('owner', 'sec_admin', 'admin'):
            self.answer_project(gitlab_project())
            self.assertEqual(self.post(who).status_code, 200, who)

    def test_without_script_a_flash_and_the_project_page(self):
        self.answer_project(gitlab_project())
        client = self.client_for(self.people['owner'])
        response = client.post(f'/project/{self.project_id}/issue-tracker/check-automatic',
                               data={'binding_target_ref': 'x/y'})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(f'/project/{self.project_id}#issue-tracker'))
        self.assertEqual(self.flashes(client), [('success', 'The target exists and takes issues.')])


if __name__ == '__main__':
    unittest.main()
