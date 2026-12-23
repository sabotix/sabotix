"""INTG-06 part A2: the Workflow block of the "Issue tracker target" section (plan §3.3, mock K24) and its routes.

With a database, the Jira Cloud-shaped server (`tests/integrations/fake_jira.py`; no real Jira) and the section's own
routes (`routes/issue_bindings.py`):

- The block is part of a Jira target's fields (`data-binding-workflow`), hidden for any other provider; every field
  and button of it names `#issueBindingForm` through the `form` attribute, never the window's own form.
- Save target keeps the policy (`save_jira_policy`: validated, audited, only what differs from the default) after the
  target itself; a policy that does not parse is a form error and writes nothing, not even the target. A form from a
  page without the block (no marker) leaves the saved policy alone.
- Check workflow reads the reference issue with the form's own, unsaved policy, posts nothing and saves nothing, and
  its answer draws the lists the form chooses from (the issue's transitions, the project's resolutions, the other
  required fields) and the check's facts and warnings.
- A maintainer sees the policy read only. Changing the project key (or the connection) of a binding that has a
  policy warns that transition ids may not exist in the other project.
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

from tests.test_intg_05_jira_cloud import _BoundCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JSON = {'Accept': 'application/json'}
FIELD = 'customfield_10432'


class _BlockCase(_BoundCase):
    """`SEC` (simple), `SAFE` (Done requires a resolution), `REQ` (Close also requires `Affected service`) on a saved
    Jira Cloud connection, a GitLab connection to choose instead, and people with each access level."""

    def setUp(self):
        super().setUp()
        from models import User
        from models.native import NativeIntegrationConnection, NativeProjectMember
        self.server.add_project('SAFE', workflow='resolution')
        self.server.add_project('REQ', workflow='required_field')
        self.server.add_issue('SAFE', status='In Progress')
        self.server.add_issue('REQ', status='In Progress')
        self.server.add_issue('SEC', status='In Progress')
        self.people = {}
        for level in ('owner', 'maintainer', 'developer'):
            user = User(id=f'intg06a2-{level}', name=f'{level.title()} Person', email=f'intg06a2-{level}@example.com')
            user.role = 'user'
            self.db.session.add(user)
            self.db.session.flush()
            self.db.session.add(NativeProjectMember(product_id=self.project_id, user_id=user.id, access_level=level))
            self.people[level] = user
        self.people['admin'] = self.admin
        self.gitlab = NativeIntegrationConnection(provider='gitlab', edition='self_hosted', name='Company GitLab',
                                                  web_url='https://gitlab.example.com', host='gitlab.example.com',
                                                  auth_kind='private_token', enabled=True, issues_enabled=True,
                                                  scm_enabled=True)
        self.db.session.add(self.gitlab)
        self.db.session.commit()

    def bind(self, target='REQ', policy=None, connection=None):
        from models.native import NativeIssueTrackerBinding
        connection = connection or self.jira
        binding = NativeIssueTrackerBinding(
            project_id=self.project_id, connection_id=connection.id, target_ref=target, enabled=True,
            issue_type_id='10004' if connection.provider == 'jira' else None,
            issue_type='Bug' if connection.provider == 'jira' else None,
            state_names={'jira': policy} if policy else None)
        self.db.session.add(binding)
        self.db.session.commit()
        return binding

    def binding(self):
        from models.native import NativeIssueTrackerBinding
        self.db.session.expire_all()
        return self.db.session.query(NativeIssueTrackerBinding).filter_by(project_id=self.project_id).first()

    def audits(self):
        from models import AuditLog
        self.db.session.expire_all()
        return [(row.action, row.detail) for row in self.db.session.query(AuditLog)
                .filter(AuditLog.target_type == 'issue_tracker_binding').order_by(AuditLog.id).all()]

    def writes(self):
        return [(seen.method, seen.path) for seen in self.server.seen if seen.method in ('POST', 'PUT', 'DELETE')]

    def page(self, who='admin'):
        response = self.client_for(self.people[who]).get(f'/project/{self.project_id}')
        self.assertEqual(response.status_code, 200, who)
        return response.get_data(as_text=True)

    @staticmethod
    def own_form(page):
        """The window's markup before the separate form (editable section), or the section to the end."""
        start = page.index('data-issue-binding-section')
        return page[start:page.index('id="issueBindingForm"')] if 'id="issueBindingForm"' in page else page[start:]

    def post(self, path='', who='admin', *, json=True, target='REQ', connection=None, wf=True, **form):
        data = {'binding_connection_id': str((connection or self.jira).id), 'binding_target_ref': target,
                'binding_enabled': '1'}
        if wf:
            data['binding_wf_present'] = '1'
        data.update(form)
        client = self.client_for(self.people[who])
        response = client.post(f'/project/{self.project_id}/issue-tracker{path}', data=data,
                               headers=JSON if json else {})
        return client, response


class BlockMarkupTest(_BlockCase):

    def test_the_block_belongs_to_a_jira_target_and_is_hidden_for_any_other(self):
        self.bind('REQ')
        section = self.own_form(self.page())
        tag = re.search(r'<[^>]*data-binding-workflow[^>]*>', section).group(0)
        self.assertIn('data-provider-only="jira"', tag)
        self.assertNotIn('hidden', tag)
        self.assertIn('Workflow', section)

        from models.native import NativeIssueTrackerBinding
        row = self.db.session.query(NativeIssueTrackerBinding).filter_by(project_id=self.project_id).one()
        row.connection_id, row.target_ref, row.issue_type_id = self.gitlab.id, 'grp/app', None
        self.db.session.commit()
        tag = re.search(r'<[^>]*data-binding-workflow[^>]*>', self.own_form(self.page())).group(0)
        self.assertIn('hidden', tag)

    def test_every_field_and_button_of_the_block_names_the_binding_form(self):
        self.bind('REQ', policy={'multi_step': True, 'reference_issue': 'REQ-1',
                                 'fields': {FIELD: {'kind': 'string', 'value': 'Security scan'}}})
        section = self.own_form(self.page())
        names = re.findall(r'<(?:input|select|button)[^>]*\b(?:name|data-binding-action)="(?:binding_wf_|check-workflow)[^>]*>',
                           section)
        self.assertGreaterEqual(len(names), 12, names)
        for tag in names:
            self.assertIn('form="issueBindingForm"', tag)
        for name in ('binding_wf_present', 'binding_wf_close_mode', 'binding_wf_close_transition',
                     'binding_wf_reopen_mode', 'binding_wf_reopen_transition', 'binding_wf_resolution_mitigated',
                     'binding_wf_resolution_risk_accepted', 'binding_wf_multi_step', 'binding_wf_reference_issue',
                     f'binding_wf_field__{FIELD}'):
            self.assertIn(f'name="{name}"', section, name)
        button = re.search(r'<button[^>]*data-binding-action="check-workflow"[^>]*>', section).group(0)
        self.assertIn(f'/project/{self.project_id}/issue-tracker/check-workflow', button)
        self.assertIn('type="submit"', button)

    def test_the_saved_policy_fills_the_block_without_asking_jira(self):
        self.bind('REQ', policy={
            'close': {'mode': 'transition', 'transition_id': '71', 'transition_name': 'Close'},
            'resolutions': {'false_p': "Won't Do"}, 'multi_step': True, 'reference_issue': 'REQ-1',
            'fields': {FIELD: {'kind': 'string', 'value': 'Security scan'}}, 'checked_at': '2026-10-04T09:40:00Z'})
        section = self.own_form(self.page())
        self.assertRegex(section, r'<input[^>]*name="binding_wf_close_mode"[^>]*value="transition"[^>]*checked')
        self.assertRegex(section, r'<option value="71\|Close" selected>Close \(71\)</option>')
        self.assertRegex(section, r'<input[^>]*name="binding_wf_reopen_mode"[^>]*value="category"[^>]*checked')
        false_p = section[section.index('name="binding_wf_resolution_false_p"'):]
        self.assertIn('<option value="Won\'t Do" selected>', html.unescape(false_p[:false_p.index('</select>')]))
        self.assertRegex(section, r'<input[^>]*name="binding_wf_multi_step"[^>]*checked')
        self.assertRegex(section, r'<input[^>]*name="binding_wf_reference_issue"[^>]*value="REQ-1"')
        self.assertRegex(section, r'<input[^>]*name="binding_wf_field__%s"[^>]*value="Security scan"' % FIELD)
        self.assertIn('Last checked Oct 4, 2026', section)
        self.assertEqual(self.server.seen, [], 'drawing the section asks Jira nothing')

    def test_a_maintainer_sees_the_policy_read_only(self):
        self.bind('REQ', policy={'close': {'mode': 'transition', 'transition_id': '71', 'transition_name': 'Close'},
                                 'reference_issue': 'REQ-1', 'multi_step': True})
        page = self.page('maintainer')
        self.assertNotIn('binding_wf_', page)
        self.assertNotIn('data-binding-workflow', page)
        readonly = page[page.index('data-issue-binding-section'):]
        self.assertIn('<dt>Workflow</dt>', readonly)
        self.assertIn('Close (71)', readonly)
        self.assertIn('REQ-1', readonly)
        self.assertNotIn('check-workflow', page)

    def test_a_default_policy_reads_as_the_default_to_a_maintainer(self):
        self.bind('SEC')
        readonly = self.page('maintainer')
        readonly = readonly[readonly.index('data-issue-binding-section'):]
        self.assertIn('<dt>Workflow</dt>', readonly)
        self.assertIn('first transition into Done', readonly)

    def test_the_footnote_no_longer_says_transitions_are_read_only_at_close(self):
        self.bind('SEC')
        _client, response = self.post('/validate', target='SEC')
        html = response.get_json()['html']
        self.assertNotIn('not here', html)
        self.assertIn('reference issue', html)

    def test_markup_rules(self):
        source = (ROOT / 'templates' / 'projects' / '_issue_tracker_binding.html').read_text()
        self.assertNotIn('<script', source)
        self.assertNotRegex(source, r'\son[a-z]+=')
        self.assertNotRegex(source, r'#[0-9a-fA-F]{3,6}\b')
        self.assertNotIn('col-md-', source)
        for name in ('git-fork', 'list-checks'):
            self.assertIn(f"icon('{name}'", source)
            self.assertIn(f'id="{name}"', (ROOT / 'static' / 'icons' / 'lucide.svg').read_text())

    def test_the_i18n_lint_is_clean(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import i18n_lint
        files = [ROOT / 'templates' / 'projects' / '_issue_tracker_binding.html']
        self.assertEqual(i18n_lint.lint_files(files), [])


class CheckWorkflowTest(_BlockCase):

    def test_check_reads_the_reference_issue_and_draws_the_lists(self):
        self.bind('REQ')
        _client, response = self.post('/check-workflow', binding_wf_reference_issue='REQ-1')
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertTrue(body['ok'], body['message'])
        html = body['html']
        # The issue's transitions: the close transition is offered by name and id.
        self.assertRegex(html, r'<option value="71\|Close">Close \(71\) → Done</option>')
        # The other required fields of its screens, with the field's id and type.
        self.assertIn(f'name="binding_wf_field__{FIELD}"', html)
        self.assertIn(f'name="binding_wf_kind__{FIELD}" value="string"', html)
        self.assertIn('Affected service', html)
        # The project's resolutions replace the saved-only list.
        self.assertRegex(html, r'name="binding_wf_resolution_mitigated"[^>]*>\s*<option value=""(?: selected)?>Default \(')
        # Facts and the warning the check found: nothing fills the field.
        self.assertIn('data-binding-validation="ok"', html)
        self.assertIn('Workflow check', html)
        self.assertIn('<dt>Reference issue</dt>', html)
        self.assertIn('<dt>Close</dt>', html)
        self.assertIn('<dt>Close needs</dt>', html)
        self.assertIn('Closing requires a field nothing fills', html)
        self.assertEqual(self.writes(), [], 'a dry run posts nothing')
        self.assertIsNone(self.binding().state_names, 'and saves nothing')
        self.assertEqual(self.audits(), [])

    def test_check_runs_the_unsaved_policy_of_the_form(self):
        self.bind('REQ')
        _client, response = self.post('/check-workflow', binding_wf_reference_issue='REQ-1',
                                      **{f'binding_wf_field__{FIELD}': 'Security scan',
                                         f'binding_wf_kind__{FIELD}': 'string'})
        html = response.get_json()['html']
        self.assertNotIn('<dt>Close needs</dt>', html)
        self.assertNotIn('Closing requires a field nothing fills', html)
        self.assertIn('<dt>Fills on close</dt>', html)
        self.assertIn('Affected service ← Security scan', html)
        # The form keeps what was typed.
        self.assertRegex(html, r'<input[^>]*name="binding_wf_field__%s"[^>]*value="Security scan"' % FIELD)
        self.assertIsNone(self.binding().state_names)

    def test_check_with_a_chosen_transition_and_resolutions_of_the_project(self):
        self.bind('SAFE')
        _client, response = self.post('/check-workflow', target='SAFE', binding_wf_reference_issue='SAFE-1',
                                      binding_wf_close_mode='transition', binding_wf_close_transition='51|Resolve',
                                      binding_wf_resolution_false_p="Won't Do")
        html = response.get_json()['html']
        self.assertIn('<dt>Resolutions</dt>', html)
        self.assertRegex(html, r'<option value="51\|Resolve" selected>Resolve \(51\) → Done</option>')
        self.assertRegex(html, r'<input[^>]*name="binding_wf_close_mode"[^>]*value="transition"[^>]*checked')
        self.assertIn('False positive', html)
        self.assertNotIn('Closing requires', html)

    def test_check_without_a_reference_issue_says_so(self):
        self.bind('SEC')
        _client, response = self.post('/check-workflow', target='SEC')
        body = response.get_json()
        self.assertTrue(body['ok'])
        self.assertIn('No reference issue is set', body['html'])
        self.assertEqual(self.server.seen and [s.path for s in self.server.seen if 'issue/' in s.path], [])

    def test_a_reference_issue_jira_does_not_have_is_a_warning_not_an_error(self):
        self.bind('SEC')
        _client, response = self.post('/check-workflow', target='SEC', binding_wf_reference_issue='SEC-99')
        body = response.get_json()
        self.assertTrue(body['ok'])
        self.assertIn('Jira could not find the reference issue', body['html'])

    def test_a_malformed_reference_issue_is_a_form_error(self):
        self.bind('SEC')
        _client, response = self.post('/check-workflow', target='SEC', binding_wf_reference_issue='sec 1')
        self.assertEqual(response.status_code, 400)
        self.assertIn('issue key', response.get_json()['message'])

    def test_only_a_jira_target_has_a_workflow_to_check(self):
        _client, response = self.post('/check-workflow', connection=self.gitlab, target='grp/app')
        self.assertEqual(response.status_code, 400)
        self.assertIn('Jira', response.get_json()['message'])
        self.assertEqual(self.server.seen, [])

    def test_checking_is_for_those_who_may_bind(self):
        self.bind('REQ')
        for who in ('maintainer', 'developer'):
            _client, response = self.post('/check-workflow', who, binding_wf_reference_issue='REQ-1')
            self.assertEqual(response.status_code, 302, who)
        self.assertEqual(self.server.seen, [])
        # ISSUE-AUTOBIND-01 part D: the full form (and its Workflow check) is admin's and sec_admin's; an owner is
        # offered the repository and the approved list, and a Jira target outside them is refused.
        _client, response = self.post('/check-workflow', 'admin', binding_wf_reference_issue='REQ-1')
        self.assertEqual(response.status_code, 200, 'admin')
        _client, response = self.post('/check-workflow', 'owner', binding_wf_reference_issue='REQ-1')
        self.assertEqual(response.status_code, 403, 'owner')

    def test_without_script_a_flash_and_the_project_page(self):
        self.bind('REQ')
        client, response = self.post('/check-workflow', json=False, binding_wf_reference_issue='REQ-1')
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(f'/project/{self.project_id}#issue-tracker'))
        self.assertTrue(self.flashes(client))

    def test_jira_that_cannot_be_asked_is_reported_not_raised(self):
        self.bind('REQ')
        self.server.on('GET', '/rest/api/3/issue/REQ-1', 503, {'errorMessages': ['down'], 'errors': {}}, times=None)
        _client, response = self.post('/check-workflow', binding_wf_reference_issue='REQ-1')
        body = response.get_json()
        self.assertFalse(body['ok'])
        self.assertIn('data-binding-validation=', body['html'])
        self.assertIn('could not be reached', body['html'])


class SaveWorkflowTest(_BlockCase):

    def test_save_keeps_the_target_then_the_policy(self):
        _client, response = self.post(
            target='REQ', binding_wf_reference_issue='REQ-1', binding_wf_close_mode='transition',
            binding_wf_close_transition='71|Close', binding_wf_resolution_false_p="Won't Do",
            binding_wf_resolution_mitigated='', binding_wf_multi_step='1',
            **{f'binding_wf_field__{FIELD}': 'Security scan', f'binding_wf_kind__{FIELD}': 'string'})
        body = response.get_json()
        self.assertTrue(body['ok'], body['message'])
        binding = self.binding()
        self.assertEqual(binding.target_ref, 'REQ')
        stored = binding.state_names['jira']
        self.assertEqual(stored['close'], {'mode': 'transition', 'transition_id': '71', 'transition_name': 'Close'})
        self.assertEqual(stored['resolutions'], {'false_p': "Won't Do"})
        self.assertEqual(stored['fields'], {FIELD: {'kind': 'string', 'value': 'Security scan'}})
        self.assertIs(stored['multi_step'], True)
        self.assertEqual(stored['reference_issue'], 'REQ-1')
        self.assertRegex(stored['checked_at'], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
        actions = [action for action, _detail in self.audits()]
        self.assertEqual(actions, ['issue_binding_create', 'issue_binding_update'])
        self.assertIn('workflow policy: close=transition 71', self.audits()[1][1])
        # The answer draws the saved policy, the check's lists included (the save validated with the reference issue).
        self.assertRegex(body['html'], r'<option value="71\|Close" selected>Close \(71\)')
        self.assertIn('Target bound and validated', body['html'])

    def test_the_default_policy_stores_nothing_and_adds_no_audit_row(self):
        _client, response = self.post(target='SEC')
        self.assertTrue(response.get_json()['ok'])
        self.assertIsNone(self.binding().state_names)
        self.assertEqual([action for action, _d in self.audits()], ['issue_binding_create'])

    def test_a_policy_that_does_not_parse_writes_nothing_not_even_the_target(self):
        _client, response = self.post(target='REQ', binding_wf_close_mode='transition',
                                      binding_wf_close_transition='')
        self.assertEqual(response.status_code, 400)
        self.assertIn('A chosen transition is named by the id or the name Jira gives.',
                      response.get_json()['message'])
        self.assertIsNone(self.binding())
        self.assertEqual(self.audits(), [])
        self.assertEqual(self.server.seen, [], 'refused before Jira is asked')

    def test_a_field_kind_this_application_does_not_fill_is_refused(self):
        _client, response = self.post(target='REQ', **{f'binding_wf_field__{FIELD}': 'x',
                                                       f'binding_wf_kind__{FIELD}': 'date'})
        self.assertEqual(response.status_code, 400)
        self.assertIn('text, number, option, list and user fields only', response.get_json()['message'])
        self.assertIsNone(self.binding())

    def test_a_malformed_reference_issue_is_refused(self):
        _client, response = self.post(target='REQ', binding_wf_reference_issue='not a key')
        self.assertEqual(response.status_code, 400)
        self.assertIsNone(self.binding())

    def test_a_page_without_the_block_leaves_the_saved_policy_alone(self):
        self.bind('REQ', policy={'multi_step': True})
        _client, response = self.post(target='REQ', wf=False)
        self.assertTrue(response.get_json()['ok'])
        self.assertEqual(self.binding().state_names, {'jira': {'multi_step': True}})

    def test_clearing_the_block_removes_the_policy(self):
        self.bind('REQ', policy={'multi_step': True, 'reference_issue': 'REQ-1'})
        _client, response = self.post(target='REQ')
        self.assertTrue(response.get_json()['ok'])
        self.assertIsNone(self.binding().state_names)
        self.assertIn('workflow policy: default', self.audits()[-1][1])

    def test_the_warnings_of_the_reference_check_do_not_block_the_save(self):
        _client, response = self.post(target='REQ', binding_wf_reference_issue='REQ-1')
        body = response.get_json()
        self.assertTrue(body['ok'])
        self.assertIsNotNone(self.binding())
        self.assertIn('Closing requires a field nothing fills', body['html'])

    def test_a_gitlab_target_has_no_policy_even_when_the_block_was_posted(self):
        # GitLab is not scripted here: the tracker cannot be asked, so the target saves with a warning.
        _client, response = self.post(connection=self.gitlab, target='grp/app', binding_wf_multi_step='1',
                                      binding_wf_reference_issue='REQ-1')
        self.assertTrue(response.get_json()['ok'])
        binding = self.binding()
        self.assertEqual(binding.connection_id, self.gitlab.id)
        self.assertIsNone(binding.state_names)


class ValidateWorkflowTest(_BlockCase):

    def test_validate_runs_the_unsaved_policy_with_its_reference_issue(self):
        self.bind('REQ')
        _client, response = self.post('/validate', binding_wf_reference_issue='REQ-1')
        body = response.get_json()
        self.assertTrue(body['ok'], body['message'])
        self.assertIn('<dt>Close</dt>', body['html'])
        self.assertIsNone(self.binding().state_names, 'Validate saves no policy')

    def test_validate_of_the_saved_binding_uses_the_saved_policy(self):
        self.bind('REQ', policy={'reference_issue': 'REQ-1'})
        _client, response = self.post('/validate', binding_wf_reference_issue='REQ-1')
        self.assertIn('<dt>Reference issue</dt>', response.get_json()['html'])


class KeyChangeWarningTest(_BlockCase):

    def warning_tag(self, html):
        return re.search(r'<[^>]*data-wf-key-warning[^>]*>', html).group(0)

    def test_the_warning_is_in_the_block_for_the_script_to_show(self):
        self.bind('REQ', policy={'multi_step': True})
        tag = self.warning_tag(self.own_form(self.page()))
        self.assertIn('hidden', tag)
        self.assertIn('data-saved-key="REQ"', tag)
        self.assertIn(f'data-saved-connection="{self.jira.id}"', tag)

    def test_a_policy_the_key_change_may_orphan_is_warned_about(self):
        self.bind('REQ', policy={'close': {'mode': 'transition', 'transition_id': '71'}})
        _client, response = self.post('/validate', target='SAFE')
        html = response.get_json()['html']
        tag = self.warning_tag(html)
        self.assertNotIn('hidden', tag)
        self.assertIn('may not exist in the other project', html)

    def test_no_policy_no_warning(self):
        self.bind('REQ')
        _client, response = self.post('/validate', target='SAFE')
        self.assertNotRegex(response.get_json()['html'], r'<div[^>]*data-wf-key-warning')

    def test_the_policy_is_kept_when_the_key_changes(self):
        self.bind('REQ', policy={'multi_step': True})
        _client, response = self.post(target='SAFE', binding_wf_multi_step='1')
        self.assertTrue(response.get_json()['ok'])
        binding = self.binding()
        self.assertEqual(binding.target_ref, 'SAFE')
        self.assertEqual(binding.state_names['jira']['multi_step'], True)


IMPACT = 'customfield_10500'
VERSIONS = 'fixVersions'
REVIEWER = 'customfield_10503'


def _boxes(markup):
    """(value, checked) of every checkbox in `markup`, unescaped."""
    found = []
    for tag in re.findall(r'<input[^>]*type="checkbox"[^>]*>', markup):
        found.append((html.unescape(re.search(r'value="([^"]*)"', tag).group(1)), bool(re.search(r'\schecked\b', tag))))
    return found


class OptionFieldsBlockTest(_BlockCase):
    """INTG-06 part A3: a required field whose screen lists `allowedValues` is a choice, not a text box. `OPT`'s Close
    requires Impact (a select), Fix versions (an array of versions) and Reviewer (a user picker Jira lists no values
    for)."""

    def setUp(self):
        super().setUp()
        self.server.add_project('OPT', workflow='option_fields')
        self.server.add_issue('OPT', status='In Progress')

    def check(self, policy_fields=None, **extra):
        form = {'binding_wf_reference_issue': 'OPT-1'}
        for field_id, (kind, value) in (policy_fields or {}).items():
            form[f'binding_wf_kind__{field_id}'] = kind
            form[f'binding_wf_field__{field_id}'] = value
            if isinstance(value, list):
                form[f'binding_wf_pick__{field_id}'] = '1'
        form.update(extra)
        _client, response = self.post('/check-workflow', target='OPT', **form)
        self.assertEqual(response.status_code, 200)
        return response.get_json()['html']

    @staticmethod
    def select_of(html_text, field_id):
        match = re.search(r'<select[^>]*name="binding_wf_field__%s"[^>]*>.*?</select>' % field_id, html_text, re.S)
        return match.group(0) if match else None

    @staticmethod
    def picker_of(html_text, field_id):
        """The picker's own markup: from the field's marker to the end of its list."""
        start = html_text.index(f'binding_wf_pick__{field_id}')
        return html_text[start:html_text.index('data-wf-picker-end', start)]

    def test_a_field_with_allowed_values_is_a_select_of_their_names(self):
        html_text = self.check()
        select = self.select_of(html_text, IMPACT)
        self.assertIsNotNone(select, 'Impact lists values: a select')
        self.assertIn('form="issueBindingForm"', select.split('>')[0])
        self.assertNotIn('multiple', select.split('>')[0])
        for name in ('Low', 'Medium', 'High'):
            self.assertIn(f'<option value="{name}">{name}</option>', select)
        self.assertRegex(select, r'<option value=""[^>]*>')
        self.assertNotRegex(html_text, r'<input[^>]*type="text"[^>]*name="binding_wf_field__%s"' % IMPACT)
        # The kind still travels with it, as for a text field.
        self.assertIn(f'name="binding_wf_kind__{IMPACT}" value="option"', html_text)

    def test_an_array_field_is_a_checkbox_picker_never_a_bare_multiple_select(self):
        html_text = self.check()
        self.assertNotRegex(html_text, r'<select[^>]*\bmultiple\b')
        self.assertIsNone(self.select_of(html_text, VERSIONS))
        picker = self.picker_of(html_text, VERSIONS)
        self.assertEqual(_boxes(picker), [('1.0', False), ('1.1', False), ('2.0', False)])
        for tag in re.findall(r'<input[^>]*type="checkbox"[^>]*>', picker):
            self.assertIn(f'name="binding_wf_field__{VERSIONS}"', tag)
            self.assertIn('form="issueBindingForm"', tag)
        # The marker tells the server these are picks, not a comma separated text.
        self.assertRegex(html_text, r'<input[^>]*type="hidden"[^>]*name="binding_wf_pick__%s"[^>]*form="issueBindingForm"'
                         % VERSIONS)
        self.assertIn(f'name="binding_wf_kind__{VERSIONS}" value="array"', html_text)

    def test_a_field_without_allowed_values_stays_a_text_box(self):
        html_text = self.check()
        self.assertRegex(html_text, r'<input[^>]*type="text"[^>]*name="binding_wf_field__%s"[^>]*form="issueBindingForm"'
                         % REVIEWER)
        self.assertIsNone(self.select_of(html_text, REVIEWER))
        self.assertNotIn(f'binding_wf_pick__{REVIEWER}', html_text)

    def test_a_text_field_of_another_project_is_unchanged(self):
        self.bind('REQ')
        _client, response = self.post('/check-workflow', binding_wf_reference_issue='REQ-1')
        html_text = response.get_json()['html']
        self.assertRegex(html_text, r'<input[^>]*type="text"[^>]*name="binding_wf_field__customfield_10432"')
        self.assertNotIn('data-wf-picker', html_text)

    def test_the_posted_value_is_preselected(self):
        html_text = self.check({IMPACT: ('option', 'High'), VERSIONS: ('array', ['1.0', '2.0'])})
        select = self.select_of(html_text, IMPACT)
        self.assertIn('<option value="High" selected>High</option>', select)
        self.assertEqual(select.count(' selected'), 1)
        self.assertNotIn('not offered', select)
        self.assertEqual(_boxes(self.picker_of(html_text, VERSIONS)), [('1.0', True), ('1.1', False), ('2.0', True)])

    def test_a_saved_value_is_matched_by_id_too_and_by_any_case(self):
        html_text = self.check({IMPACT: ('option', '10601')})
        self.assertIn('<option value="Medium" selected>Medium</option>', self.select_of(html_text, IMPACT))
        html_text = self.check({IMPACT: ('option', 'low')})
        self.assertIn('<option value="Low" selected>Low</option>', self.select_of(html_text, IMPACT))

    def test_a_stale_value_is_kept_and_marked(self):
        html_text = self.check({IMPACT: ('option', 'Critical'), VERSIONS: ('array', ['1.0', '0.9'])})
        select = self.select_of(html_text, IMPACT)
        self.assertIn('<option value="Critical" selected>Critical (not offered by Jira any more)</option>', select)
        self.assertEqual(select.count(' selected'), 1)
        picker = self.picker_of(html_text, VERSIONS)
        self.assertEqual(sorted(_boxes(picker)), [('0.9', True), ('1.0', True), ('1.1', False), ('2.0', False)])
        self.assertEqual(picker.count('>0.9 (not offered by Jira any more)</span>'), 1)
        self.assertEqual(picker.count('(not offered by Jira any more)</span>'), 1, 'only the stale value is marked')

    def test_names_with_markup_are_escaped(self):
        html_text = self.check({IMPACT: ('option', '<b>x</b> "q"')})
        self.assertNotIn('<b>x</b>', html_text)
        self.assertIn('&lt;b&gt;x&lt;/b&gt;', html_text)

    def test_the_page_before_a_check_shows_the_saved_value_in_a_text_box(self):
        self.bind('OPT', policy={'reference_issue': 'OPT-1',
                                 'fields': {IMPACT: {'kind': 'option', 'value': 'High'}}})
        section = self.own_form(self.page())
        self.assertRegex(section, r'<input[^>]*type="text"[^>]*name="binding_wf_field__%s"[^>]*value="High"' % IMPACT)
        self.assertEqual(self.server.seen, [], 'drawing the section asks Jira nothing')

    def test_the_list_is_wired_by_the_script_not_inline(self):
        html_text = self.check()
        self.assertNotRegex(html_text, r'\son[a-z]+=')
        self.assertNotIn('<script', html_text)
        script = (ROOT / 'static' / 'js' / 'secops.js').read_text()
        self.assertIn('initWorkflowPickers', script)


class SaveOptionFieldsTest(_BlockCase):
    """A saved choice keeps the policy's own format (names, or a list of names for an array); one Jira does not offer
    is refused with the list it does."""

    def setUp(self):
        super().setUp()
        self.server.add_project('OPT', workflow='option_fields')
        self.server.add_issue('OPT', status='In Progress')

    def save(self, fields, **extra):
        form = {'binding_wf_reference_issue': 'OPT-1'}
        for field_id, (kind, value) in fields.items():
            form[f'binding_wf_kind__{field_id}'] = kind
            form[f'binding_wf_field__{field_id}'] = value
            if isinstance(value, list):
                form[f'binding_wf_pick__{field_id}'] = '1'
        form.update(extra)
        return self.post(target='OPT', **form)[1]

    def test_a_choice_is_stored_as_the_name_and_an_array_as_a_list_of_names(self):
        response = self.save({IMPACT: ('option', 'High'), VERSIONS: ('array', ['1.0', '2.0']),
                              REVIEWER: ('user', '712020:abc')})
        body = response.get_json()
        self.assertTrue(body['ok'], body['message'])
        stored = self.binding().state_names['jira']['fields']
        self.assertEqual(stored, {IMPACT: {'kind': 'option', 'value': 'High'},
                                  VERSIONS: {'kind': 'array', 'value': ['1.0', '2.0']},
                                  REVIEWER: {'kind': 'user', 'value': '712020:abc'}})
        # The answer draws the saved choices selected.
        self.assertIn('<option value="High" selected>High</option>', body['html'])

    def test_a_name_with_a_comma_is_one_value_not_two(self):
        from tests.integrations import fake_jira
        original = fake_jira.FIX_VERSIONS['allowedValues']
        self.addCleanup(fake_jira.FIX_VERSIONS.__setitem__, 'allowedValues', original)
        fake_jira.FIX_VERSIONS['allowedValues'] = original + [{'id': '10703', 'name': 'Hotfix, 2.1'}]
        response = self.save({VERSIONS: ('array', ['Hotfix, 2.1', '1.0'])})
        self.assertTrue(response.get_json()['ok'], response.get_json()['message'])
        self.assertEqual(self.binding().state_names['jira']['fields'][VERSIONS]['value'], ['Hotfix, 2.1', '1.0'])

    def test_a_value_jira_does_not_offer_is_refused_and_nothing_is_written(self):
        response = self.save({IMPACT: ('option', 'Critical')})
        body = response.get_json()
        self.assertEqual(response.status_code, 400)
        self.assertFalse(body['ok'])
        self.assertIn('Impact does not offer "Critical". Jira lists: Low, Medium, High.', html.unescape(body['message']))
        self.assertIsNone(self.binding(), 'not even the target')
        self.assertEqual(self.audits(), [])
        self.assertEqual(self.writes(), [])
        # The form is drawn again with the choice and the bad value marked, so the person can change it.
        self.assertIn('<option value="Critical" selected>Critical (not offered by Jira any more)</option>',
                      body['html'])

    def test_one_array_value_outside_the_list_refuses_the_whole_field(self):
        response = self.save({VERSIONS: ('array', ['1.0', '9.9'])})
        self.assertEqual(response.status_code, 400)
        self.assertIn('Fix versions does not offer "9.9". Jira lists: 1.0, 1.1, 2.0.',
                      html.unescape(response.get_json()['message']))
        self.assertIsNone(self.binding())

    def test_a_value_matches_by_id_or_any_case_so_it_is_not_refused(self):
        response = self.save({IMPACT: ('option', '10602')})
        self.assertTrue(response.get_json()['ok'], response.get_json()['message'])
        response = self.save({IMPACT: ('option', 'high')})
        self.assertTrue(response.get_json()['ok'], response.get_json()['message'])

    def test_a_stale_value_that_is_already_saved_is_kept_until_it_is_changed(self):
        self.bind('OPT', policy={'reference_issue': 'OPT-1', 'fields': {
            IMPACT: {'kind': 'option', 'value': 'Critical'}, VERSIONS: {'kind': 'array', 'value': ['0.9']}}})
        response = self.save({IMPACT: ('option', 'Critical'), VERSIONS: ('array', ['0.9', '1.0'])})
        body = response.get_json()
        self.assertTrue(body['ok'], body['message'])
        stored = self.binding().state_names['jira']['fields']
        self.assertEqual(stored[IMPACT]['value'], 'Critical')
        self.assertEqual(stored[VERSIONS]['value'], ['0.9', '1.0'])
        # Changed to another value Jira does not offer: refused.
        response = self.save({IMPACT: ('option', 'Urgent')})
        self.assertEqual(response.status_code, 400)
        self.assertIn('Impact does not offer "Urgent"', html.unescape(response.get_json()['message']))
        self.assertEqual(self.binding().state_names['jira']['fields'][IMPACT]['value'], 'Critical')

    def test_without_a_check_there_is_nothing_to_refuse_against(self):
        # No reference issue: no list was read with the save, so the value is stored as typed (text box).
        response = self.save({IMPACT: ('option', 'Critical')}, binding_wf_reference_issue='')
        self.assertTrue(response.get_json()['ok'], response.get_json()['message'])
        self.assertEqual(self.binding().state_names['jira']['fields'][IMPACT]['value'], 'Critical')

    def test_a_field_the_check_lists_no_values_for_takes_what_was_typed(self):
        response = self.save({REVIEWER: ('user', 'anyone')})
        self.assertTrue(response.get_json()['ok'], response.get_json()['message'])
        self.assertEqual(self.binding().state_names['jira']['fields'][REVIEWER]['value'], 'anyone')


if __name__ == '__main__':
    unittest.main()
