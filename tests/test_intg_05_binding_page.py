"""INTG-05 part A: the "Issue tracker target" section of the Project Settings window and its routes
(routes/issue_bindings.py, templates/projects/_issue_tracker_binding.html; K18 b).

- Who sees what: admin, sec_admin and the owner get the editable section; a maintainer gets it read only, with who
  can change it; a developer has no Settings window at all.
- The routes are owner/role checked (a maintainer and a developer are turned away; nothing is written) and answer the
  section's script with JSON carrying the section rendered again; without script, a flash and the project page.
- The section's fields belong to `#issueBindingForm`, outside the window's own form, so Save Changes never carries
  them; no inline script; `col-lg-*` columns (the window is 500 px wide between 576 and 991 px); the connection select
  clips its text (WebKit). No credential and no address but the connection's host reaches the page.
- The project mappings page offers "Convert to binding" per row and in one go; the mapping stays.
"""
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.integrations.recorder import Answer  # noqa: E402
from tests.intg02c_support import PROJECT  # noqa: E402
from tests.intg05_support import CONNECTION_TOKEN, BindingCase, gitlab_project  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JSON = {'Accept': 'application/json'}


class SectionTest(BindingCase):

    def page(self, who):
        response = self.client_for(self.people[who]).get(f'/project/{self.project_id}')
        self.assertEqual(response.status_code, 200, who)
        return response.get_data(as_text=True)

    def test_who_sees_what(self):
        for who in ('admin', 'sec_admin'):
            page = self.page(who)
            self.assertIn('data-issue-binding-section', page, who)
            self.assertIn('name="binding_target_ref"', page, who)
            self.assertNotIn('name="binding_pick"', page, who)
            self.assertIn('id="issueBindingForm"', page, who)
        # ISSUE-AUTOBIND-01 part D: the owner gets the picker, not the connection and target fields.
        owner = self.page('owner')
        self.assertIn('data-issue-binding-section', owner)
        self.assertIn('name="binding_pick"', owner)
        self.assertNotIn('name="binding_target_ref"', owner)
        self.assertIn('id="issueBindingForm"', owner)
        maintainer = self.page('maintainer')
        self.assertIn('data-issue-binding-section', maintainer)
        self.assertNotIn('name="binding_target_ref"', maintainer)
        self.assertNotIn('id="issueBindingForm"', maintainer)
        self.assertIn('Only administrators, the security team and the owners of this project (Owner Person) can '
                      'change the target.', maintainer)
        self.assertNotIn('data-issue-binding-section', self.page('developer'))

    def test_the_section_s_fields_belong_to_their_own_form(self):
        page = self.page('sec_admin')
        settings_form = page[page.index('id="productSettingsModal"'):]
        own_form = settings_form[:settings_form.index('id="issueBindingForm"')]
        # Every field and button of the section names the separate form; the window's form carries none of them.
        for name in ('binding_connection_id', 'binding_target_ref', 'binding_enabled'):
            tag = re.search(r'<[^>]*name="%s"[^>]*>' % name, own_form).group(0)
            self.assertIn('form="issueBindingForm"', tag, name)
        for action in ('validate', 'save'):
            tag = re.search(r'<button[^>]*data-binding-action="%s"[^>]*>' % action, own_form).group(0)
            self.assertIn('form="issueBindingForm"', tag)
            self.assertIn(f'/project/{self.project_id}/issue-tracker', tag)
        # The separate form sits after the window's form closes: forms cannot nest.
        self.assertLess(settings_form.index('</form>'), settings_form.index('id="issueBindingForm"'))
        # The owner's picker and its button name the separate form as well (INTG-05 rule).
        owner = self.page('owner')
        owner_form = owner[owner.index('id="productSettingsModal"'):]
        owner_form = owner_form[:owner_form.index('id="issueBindingForm"')]
        self.assertIn('form="issueBindingForm"', re.search(r'<[^>]*name="binding_pick"[^>]*>', owner_form).group(0))
        pick = re.search(r'<button[^>]*data-binding-action="pick"[^>]*>', owner_form).group(0)
        self.assertIn('form="issueBindingForm"', pick)
        self.assertIn(f'/project/{self.project_id}/issue-tracker/owner-pick', pick)

    def test_markup_rules(self):
        source = (ROOT / 'templates' / 'projects' / '_issue_tracker_binding.html').read_text()
        self.assertNotIn('<script', source)
        self.assertNotRegex(source, r'\son[a-z]+=')
        self.assertNotIn('col-md-', source)
        self.assertIn('col-lg-6', source)
        self.assertRegex(source, r'select\.form-select \{[^}]*overflow: hidden')
        self.assertNotRegex(source, r'#[0-9a-fA-F]{3,6}\b')

    def test_no_credential_and_no_address_but_the_connection_s_host(self):
        self.bind()
        page = self.page('sec_admin')
        section = page[page.index('data-issue-binding-section'):page.index('id="issueBindingForm"')]
        self.assertNotIn(CONNECTION_TOKEN, page)
        self.assertNotIn('glpat-test-token', page)
        self.assertEqual(re.findall(r'https?://[^\s"\'<]+', section), [])
        self.assertIn('gitlab.example.com', section)

    def test_a_binding_on_another_connection_has_no_legacy_address_warning(self):
        # Since INTG-03 C2 a binding opens issues on its own connection; the section says nothing about GITLAB_URL.
        other = self.make_connection(name='Other GitLab', host='gitlab.other.example')
        self.bind(connection=other)
        page = self.page('sec_admin')
        section = page[page.index('data-issue-binding-section'):page.index('id="issueBindingForm"')]
        self.assertIn('gitlab.other.example', section)
        self.assertNotIn('cannot be opened through this connection yet', section)
        self.assertNotIn('GitLab address in Settings', section)

    def test_the_legacy_mapping_note_and_its_convert_button(self):
        from models.dashboard import ProjectMapping
        self.db.session.add(ProjectMapping(product_name='intg02c-project', gitlab_path='grp/mapped'))
        self.db.session.commit()
        page = self.page('owner')
        self.assertIn('data-binding-legacy-mapping', page)
        tag = re.search(r'<button[^>]*data-binding-action="convert"[^>]*>', page).group(0)
        self.assertNotIn('disabled', tag)
        self.assertIn('Legacy project mapping', page)

    def test_the_i18n_lint_is_clean(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import i18n_lint
        files = [ROOT / 'templates' / 'projects' / '_issue_tracker_binding.html',
                 ROOT / 'templates' / 'projects' / '_issue_owner_picker.html', ROOT / 'templates' / 'finding.html',
                 ROOT / 'templates' / 'config.html', ROOT / 'templates' / 'project.html']
        self.assertEqual(i18n_lint.lint_files(files), [])


class RoutesTest(BindingCase):

    def post(self, who, path='', *, json=True, **form):
        data = {'binding_connection_id': str(self.connection.id), 'binding_target_ref': PROJECT,
                'binding_enabled': '1'}
        data.update(form)
        client = self.client_for(self.people[who])
        response = client.post(f'/project/{self.project_id}/issue-tracker{path}', data=data,
                               headers=JSON if json else {})
        return client, response

    def test_the_permission_matrix(self):
        for who in ('maintainer', 'developer'):
            for path in ('', '/validate', '/delete', '/convert'):
                _client, response = self.post(who, path)
                self.assertEqual(response.status_code, 302, (who, path))
        self.assertIsNone(self.binding())
        self.assertEqual(self.rec.calls, [])
        for who in ('owner', 'sec_admin', 'admin'):
            self.answer_project(gitlab_project())
            _client, response = self.post(who)
            self.assertEqual(response.status_code, 200, who)
            self.assertTrue(response.get_json()['ok'], who)
        self.assertEqual([a for a, _d in self.binding_audits()],
                         ['issue_binding_create', 'issue_binding_update', 'issue_binding_update'])

    def test_save_answers_with_the_section_rendered_again(self):
        self.answer_project(gitlab_project())
        _client, response = self.post('owner')
        body = response.get_json()
        self.assertTrue(body['ok'])
        self.assertIn('data-issue-binding-section', body['html'])
        self.assertIn('data-binding-validation="ok"', body['html'])
        self.assertIn('Target bound and validated.', body['html'])
        self.assertEqual(self.binding().target_ref, PROJECT)

    def test_a_refused_target_is_not_saved_and_says_why(self):
        self.answer_project(Answer(404, {'message': '404 Project Not Found'}))
        _client, response = self.post('owner')
        self.assertEqual(response.status_code, 422)
        body = response.get_json()
        self.assertFalse(body['ok'])
        self.assertIn('data-binding-validation="target_missing"', body['html'])
        # The tracker's own words are never shown.
        self.assertNotIn('404 Project Not Found', body['html'])
        self.assertIsNone(self.binding())

    def test_a_malformed_target_is_a_form_error(self):
        _client, response = self.post('owner', binding_target_ref='not a path')
        self.assertEqual(response.status_code, 400)
        self.assertIn('A GitLab target is a project path', response.get_json()['message'])
        self.assertEqual(self.rec.calls, [])

    def test_validate_checks_without_saving(self):
        self.answer_project(gitlab_project())
        _client, response = self.post('owner', '/validate')
        self.assertTrue(response.get_json()['ok'])
        self.assertIsNone(self.binding())
        self.assertEqual(self.binding_audits(), [])

    def test_validate_on_the_saved_target_records_it(self):
        self.bind()
        self.answer_project(Answer(503, {'message': 'down'}))
        _client, response = self.post('owner', '/validate')
        self.assertFalse(response.get_json()['ok'])
        self.assertEqual(self.binding().last_validation_error_class, 'transient')
        self.assertEqual([a for a, _d in self.binding_audits()], ['issue_binding_validate'])

    def test_without_script_a_flash_and_the_project_page(self):
        self.answer_project(gitlab_project())
        client, response = self.post('owner', json=False)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(f'/project/{self.project_id}#issue-tracker'))
        self.assertEqual(self.flashes(client), [('success', 'Target bound and validated.')])

    def test_remove(self):
        self.bind()
        _client, response = self.post('owner', '/delete')
        self.assertTrue(response.get_json()['ok'])
        self.assertIsNone(self.binding())
        self.assertEqual([a for a, _d in self.binding_audits()], ['issue_binding_delete'])

    def test_convert_from_the_section(self):
        from models.dashboard import ProjectMapping
        self.db.session.add(ProjectMapping(product_name='intg02c-project', gitlab_path='grp/mapped'))
        self.db.session.commit()
        self.rec.on('GET', '/api/v4/projects/grp%2Fmapped', gitlab_project())
        _client, response = self.post('owner', '/convert')
        self.assertTrue(response.get_json()['ok'])
        self.assertEqual(self.binding().target_ref, 'grp/mapped')


class JiraSectionTest(BindingCase):
    """INTG-05 part C: a Jira connection's section draws the issue type, the security level and the severity ->
    priority rows; their lists come from validation (createmeta, scripted here at `Session.send` from
    `tests/fixtures/integrations/jira/`), the saved values without one."""

    def setUp(self):
        super().setUp()
        self.jira = self.make_connection(name='Acme Jira', host='acme.atlassian.net', provider='jira',
                                         edition='cloud', auth_kind='basic_email_token')
        self.jira.username = 'security-bot@acme.example'
        self.jira.scm_enabled = False
        self.db.session.commit()

    def answer_createmeta(self, times=1):
        from tests.integrations.fake_jira import fixture
        for _ in range(times):
            self.rec.on('GET', '/rest/api/3/project/SEC', Answer(200, fixture('project')))
            self.rec.on('GET', '/rest/api/3/issue/createmeta/SEC/issuetypes', Answer(200, fixture('createmeta_issuetypes')))
            self.rec.on('GET', '/rest/api/3/issue/createmeta/SEC/issuetypes/10004',
                        Answer(200, fixture('createmeta_fields_bug')))
            self.rec.on('GET', '/rest/api/3/project/SEC/statuses', Answer(200, fixture('project_statuses')))

    def post(self, path='', **form):
        data = {'binding_connection_id': str(self.jira.id), 'binding_target_ref': 'SEC', 'binding_enabled': '1'}
        data.update(form)
        client = self.client_for(self.people['sec_admin'])
        return client.post(f'/project/{self.project_id}/issue-tracker{path}', data=data, headers=JSON)

    def section(self, page):
        return page[page.index('data-issue-binding-section'):page.index('id="issueBindingForm"')]

    def test_the_jira_rows_with_a_saved_binding(self):
        from models.native import NativeIssueTrackerBinding
        self.db.session.add(NativeIssueTrackerBinding(
            project_id=self.project_id, connection_id=self.jira.id, target_ref='SEC', enabled=True,
            issue_type_id='10004', issue_type='Bug', security_level_id='10000', priority_map={'Info': None}))
        self.db.session.commit()
        page = self.client_for(self.people['sec_admin']).get(f'/project/{self.project_id}').get_data(as_text=True)
        section = self.section(page)
        block = re.search(r'<div[^>]*data-binding-jira[^>]*>', section).group(0)
        self.assertNotIn('hidden', block)
        self.assertRegex(section, r'<option value="10004" selected>Bug \(10004\)</option>')
        for severity in ('Critical', 'High', 'Medium', 'Low', 'Info'):
            tag = re.search(r'<select[^>]*name="binding_priority_%s"[^>]*>' % severity, section).group(0)
            self.assertIn('form="issueBindingForm"', tag)
        info = section[section.index('name="binding_priority_Info"'):]
        info = info[:info.index('</select>')]
        self.assertRegex(info, r'<option value="-" selected>')
        self.assertIn('name="binding_security_level_id"', section)
        self.assertEqual(self.rec.calls, [], 'drawing the section asks Jira nothing')
        readonly = self.section_readonly()
        self.assertIn('Bug (10004)', readonly)
        self.assertIn('Info → none', readonly)

    def section_readonly(self):
        page = self.client_for(self.people['maintainer']).get(f'/project/{self.project_id}').get_data(as_text=True)
        return page[page.index('data-issue-binding-section'):]

    def test_validate_loads_the_lists_and_save_keeps_them(self):
        self.answer_createmeta()
        response = self.post('/validate')
        body = response.get_json()
        self.assertTrue(body['ok'], body['message'])
        html = body['html']
        self.assertIn('Task (10002)', html)
        self.assertRegex(html, r'<option value="10003" disabled>Sub-task \(10003\) — a sub-task needs a parent')
        self.assertIn('Security team only (10001)', html)
        self.assertIn('<dt>Statuses</dt><dd>To Do: To Do · In Progress: In Progress · Done: Done</dd>', html)
        self.assertNotIn('Transitions', html)
        self.assertIsNone(self.binding(), 'Validate saves nothing')

        self.answer_createmeta()
        response = self.post(binding_issue_type_id='10004', binding_security_level_id='10001',
                             binding_priority_Critical='Highest', binding_priority_Info='Low',
                             binding_priority_Low='-', binding_labels='team a')
        self.assertTrue(response.get_json()['ok'], response.get_json()['message'])
        binding = self.binding()
        self.assertEqual((binding.issue_type_id, binding.issue_type, binding.security_level_id, binding.labels),
                         ('10004', 'Bug', '10001', 'team a'))
        self.assertEqual(binding.priority_map, {'Low': None, 'Info': 'Low'})
        (action, detail), = self.binding_audits()
        self.assertEqual(action, 'issue_binding_create')
        self.assertIn('issue type: 10004, security level: 10001', detail)

    def test_a_type_that_requires_a_field_is_refused_with_its_name(self):
        from tests.integrations.fake_jira import fixture
        self.rec.on('GET', '/rest/api/3/project/SEC', Answer(200, fixture('project')))
        self.rec.on('GET', '/rest/api/3/issue/createmeta/SEC/issuetypes', Answer(200, fixture('createmeta_issuetypes')))
        self.rec.on('GET', '/rest/api/3/issue/createmeta/SEC/issuetypes/10010',
                    Answer(200, fixture('createmeta_fields_incident')))
        response = self.post(binding_issue_type_id='10010')
        self.assertEqual(response.status_code, 422)
        html = response.get_json()['html']
        self.assertIn('data-binding-validation="rejected"', html)
        self.assertIn('<dt>Required fields</dt><dd class="text-danger-emphasis">Affected service</dd>', html)
        self.assertIsNone(self.binding())

    def test_a_malformed_key_or_id_is_a_form_error(self):
        response = self.post(binding_target_ref='sec')
        self.assertEqual(response.status_code, 400)
        response = self.post(binding_issue_type_id='10004 OR 1=1')
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.rec.calls, [])


class AzureBoardsSectionTest(BindingCase):
    """INTG-05 part D: an Azure DevOps connection's section draws the work item type, the area path and the iteration
    path; the type list comes from validation (scripted here at `Session.send`), the saved values without one."""

    PROJECT_GUID = 'eb6e4656-77fc-42a1-9181-4c6d8e9da5d1'
    AGILE_BUG = [{'name': 'New', 'category': 'Proposed'}, {'name': 'Active', 'category': 'InProgress'},
                 {'name': 'Resolved', 'category': 'Resolved'}, {'name': 'Closed', 'category': 'Completed'},
                 {'name': 'Removed', 'category': 'Removed'}]

    def setUp(self):
        super().setUp()
        self.ado = self.make_connection(name='Fabrikam', host='dev.azure.com', provider='azure_devops',
                                        edition='cloud', auth_kind='basic_pat')
        self.ado.web_url = 'https://dev.azure.com/fabrikam'
        self.ado.scm_enabled = False
        self.db.session.commit()

    def answer_reads(self, validate=None):
        self.rec.on('GET', '/fabrikam/_apis/projects/Payments',
                    Answer(200, {'id': self.PROJECT_GUID, 'name': 'Payments', 'state': 'wellFormed'}))
        self.rec.on('GET', '/fabrikam/Payments/_apis/wit/workitemtypes',
                    Answer(200, {'count': 3, 'value': [{'name': 'Bug'}, {'name': 'Issue'}, {'name': 'Task'}]}))
        self.rec.on('GET', '/fabrikam/Payments/_apis/wit/workitemtypes/Bug/states',
                    Answer(200, {'count': 5, 'value': self.AGILE_BUG}))
        self.rec.on('POST', '/fabrikam/Payments/_apis/wit/workitems/$Bug', validate or Answer(200, {'fields': {}}))

    def post(self, path='', **form):
        data = {'binding_connection_id': str(self.ado.id), 'binding_target_ref': 'Payments', 'binding_enabled': '1'}
        data.update(form)
        client = self.client_for(self.people['sec_admin'])
        return client.post(f'/project/{self.project_id}/issue-tracker{path}', data=data, headers=JSON)

    def section(self, page):
        return page[page.index('data-issue-binding-section'):page.index('id="issueBindingForm"')]

    def test_the_azure_boards_rows_with_a_saved_binding(self):
        from models.native import NativeIssueTrackerBinding
        self.db.session.add(NativeIssueTrackerBinding(
            project_id=self.project_id, connection_id=self.ado.id, target_ref='Payments', enabled=True,
            issue_type='Bug', area_path='Payments\\Security',
            state_names={'azure_devops': {'type': 'Bug', 'close': 'Closed', 'reopen': 'New', 'closed': ['Closed']}}))
        self.db.session.commit()
        page = self.client_for(self.people['sec_admin']).get(f'/project/{self.project_id}').get_data(as_text=True)
        section = self.section(page)
        block = re.search(r'<div[^>]*data-binding-ado[^>]*>', section).group(0)
        self.assertNotIn('hidden', block)
        self.assertRegex(re.search(r'<div[^>]*data-binding-jira[^>]*>', section).group(0), r'\shidden')
        self.assertRegex(section, r'<option value="Bug" selected>Bug</option>')
        for name in ('binding_work_item_type', 'binding_area_path', 'binding_iteration_path'):
            tag = re.search(r'<(?:select|input)[^>]*name="%s"[^>]*>' % name, section).group(0)
            self.assertIn('form="issueBindingForm"', tag)
        self.assertIn('value="Payments\\Security"', section)
        self.assertIn('Closing moves a work item to Closed, reopening to New', section)
        self.assertIn('Azure DevOps: the project name', section)
        self.assertEqual(self.rec.calls, [], 'drawing the section asks Azure DevOps nothing')
        page = self.client_for(self.people['maintainer']).get(f'/project/{self.project_id}').get_data(as_text=True)
        readonly = page[page.index('data-issue-binding-section'):]
        self.assertIn('<dt>Work item type</dt><dd>Bug</dd>', readonly)
        self.assertIn('Payments\\Security', readonly)

    def test_validate_loads_the_types_and_save_keeps_them(self):
        self.answer_reads()
        response = self.post('/validate', binding_area_path='Payments\\Security')
        body = response.get_json()
        self.assertTrue(body['ok'], body['message'])
        html = body['html']
        self.assertIn('<option value="Issue">Issue</option>', html)
        self.assertIn('<dt>States</dt><dd>Close: Closed · Reopen: New</dd>', html)
        self.assertIsNone(self.binding(), 'Validate saves nothing')
        [validate] = [call for call in self.rec.calls if call.method == 'POST']
        self.assertEqual(dict(validate.query).get('validateOnly'), 'true')

        self.answer_reads()
        response = self.post(binding_work_item_type='Bug', binding_area_path='Payments\\Security',
                             binding_iteration_path='', binding_labels='team-a')
        self.assertTrue(response.get_json()['ok'], response.get_json()['message'])
        binding = self.binding()
        self.assertEqual((binding.issue_type, binding.area_path, binding.iteration_path, binding.labels),
                         ('Bug', 'Payments\\Security', None, 'team-a'))
        self.assertEqual(binding.state_names['azure_devops']['reopen'], 'New')
        (action, detail), = self.binding_audits()
        self.assertEqual(action, 'issue_binding_create')
        self.assertIn('work item type: Bug, area path: Payments\\Security', detail)

    def test_a_refused_area_path_is_not_saved_and_says_why(self):
        self.answer_reads(Answer(400, {'message': "TF401347: Invalid tree name given for work item -1, field "
                                                  "'System.AreaPath'.", 'typeKey': 'WorkItemFieldInvalidTreeName'}))
        response = self.post(binding_area_path='Payments\\Nowhere')
        self.assertEqual(response.status_code, 422)
        html = response.get_json()['html']
        self.assertIn('data-binding-validation="rejected"', html)
        self.assertIn('Azure DevOps refused the area path', html)
        self.assertNotIn('TF401347', html)
        self.assertIsNone(self.binding())

    def test_a_malformed_path_or_type_is_a_form_error(self):
        for form in ({'binding_area_path': 'Payments/Security'}, {'binding_work_item_type': 'Bug$x'},
                     {'binding_target_ref': 'org/Payments'}):
            with self.subTest(form=form):
                self.assertEqual(self.post(**form).status_code, 400)
        self.assertEqual(self.rec.calls, [])


class ConnectionDeleteTest(BindingCase):

    def test_a_connection_a_project_is_bound_to_is_not_deleted(self):
        from models.native import NativeIntegrationConnection
        self.bind()
        client = self.client_for(self.admin)
        response = client.post(f'/config/integrations/{self.connection.id}/delete')
        self.assertEqual(response.status_code, 302)
        self.assertIsNotNone(self.db.session.get(NativeIntegrationConnection, self.connection.id))
        self.assertIn('is the issue tracker target of 1 project', self.flashes(client)[0][1])


class MappingsPageTest(BindingCase):

    def test_convert_per_row_and_all(self):
        from models.dashboard import ProjectMapping
        mapping = ProjectMapping(product_name='intg02c-project', gitlab_path='grp/mapped')
        self.db.session.add_all([mapping, ProjectMapping(product_name='gone-project', gitlab_path='grp/gone')])
        self.db.session.commit()
        # The page lists GitLab's projects for its "add" field (legacy settings, through GitLabService).
        self.rec.on('GET', '/api/v4/projects', Answer(200, []), Answer(200, []))
        client = self.client_for(self.admin)
        page = client.get('/config').get_data(as_text=True)
        self.assertIn('data-status-band="intg05-mappings"', page)
        self.assertIn('data-mapping-convert="ready"', page)
        self.assertIn('data-mapping-convert="no_project"', page)
        self.assertIn('Convert all to bindings', page)

        self.rec.on('GET', '/api/v4/projects/grp%2Fmapped', gitlab_project())
        client.post(f'/config/mapping/{mapping.id}/convert')
        self.assertEqual(self.binding().target_ref, 'grp/mapped')
        self.assertIsNotNone(self.db.session.get(ProjectMapping, mapping.id))
        self.assertIn('data-mapping-convert="already_bound"', client.get('/config').get_data(as_text=True))

        client.post('/config/mapping/convert-all')
        self.assertIn(('success', "Converted 0 mapping(s) (0 not validated); 0 refused by the tracker; 2 cannot be "
                                  "converted; 0 left for the next click."), self.flashes(client))

    def test_converting_is_the_admin_s(self):
        from models.dashboard import ProjectMapping
        mapping = ProjectMapping(product_name='intg02c-project', gitlab_path='grp/mapped')
        self.db.session.add(mapping)
        self.db.session.commit()
        for who in ('sec_admin', 'owner'):
            response = self.client_for(self.people[who]).post(f'/config/mapping/{mapping.id}/convert')
            self.assertIn(response.status_code, (302, 403), who)
        self.assertIsNone(self.binding())
        self.assertEqual(self.rec.calls, [])


if __name__ == '__main__':
    unittest.main()
