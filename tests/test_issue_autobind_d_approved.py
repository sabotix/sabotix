"""ISSUE-AUTOBIND-01 part D: the approved target list and the Project owner's picker (plan section 6, mock section 3).

- Authority: admin and sec_admin write the list (add, validate, remove); a Project's owner, a maintainer, a developer
  and a viewer get 403 and nothing is written or asked of a tracker. Approving validates first (a definite refusal
  writes nothing), every write has its audit row in the same transaction (a failing audit leaves no entry, no removal).
- The owner's picker offers "use the default", the Project's own repository and the approved targets, and only those;
  admin and sec_admin keep the full form. The server decides: an owner's POST outside the list is forbidden (save,
  validate, check workflow and the picker itself), an admin's is saved as before.
- The picker's writes: the repository saves a Project row equal to the automatic target, an approved target saves a row
  on it, "use the default" removes the row and the page shows the layer underneath; each audited.
- A Project row off the list keeps working (`creation_decision` does not read the list) and is marked, on the Project
  page for everyone who sees the section and on the rollout preview; removing an approval changes no binding.
- Statements: the picker, the card and the preview's mark do not grow with the number of approvals or Projects.
"""
import html
import os
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import sql_counter  # noqa: E402
from tests.integrations.recorder import Answer  # noqa: E402
from tests.intg05_support import gitlab_project  # noqa: E402
from tests.issue_autobind_support import PageCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JSON = {'Accept': 'application/json'}
CARD = '/config/issue-target-approvals'
FEATURES = '/config/connected-features'
PREVIEW = '/config/issue-targets'
REPOSITORY = 'grp/app'
SECURITY = 'team/security'


def api_path(ref):
    return '/api/v4/projects/' + ref.replace('/', '%2F')


class ApprovalCase(PageCase):
    """The page case (a Project at `https://gitlab.example.com/grp/app`, the saved GitLab connection for that host, the
    switch on, people of each level) with helpers for approvals."""

    def setUp(self):
        super().setUp()
        from models import User
        viewer = User(id='d-viewer', name='Viewer', email='d-viewer@example.com')
        viewer.role = 'viewer'
        self.db.session.add(viewer)
        self.db.session.commit()
        self.people['viewer'] = viewer

    # -- the list ------------------------------------------------------------------------------------------------

    def answer(self, ref, *, issues=True, status=200, project_id=7001):
        if status == 404:
            self.rec.on('GET', api_path(ref), Answer(404, {'message': '404 Project Not Found'}))
        else:
            self.rec.on('GET', api_path(ref), gitlab_project(project_id, issues=issues, name=f'Team / {ref}'))

    def approve(self, ref=SECURITY, *, note=None, connection=None, name=None, by=None):
        """An entry written straight to the table (no validation, no audit): for tests about its readers."""
        from models.native import NativeIssueTargetApproval
        row = NativeIssueTargetApproval(connection_id=(connection or self.connection).id, target_ref=ref, note=note,
                                        target_name=name, created_by_id=getattr(by, 'id', None))
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def entries(self):
        from models.native import NativeIssueTargetApproval
        self.db.session.expire_all()
        return [(row.target_ref, row.note) for row in
                self.db.session.query(NativeIssueTargetApproval).order_by(NativeIssueTargetApproval.id).all()]

    def approval_audits(self):
        from models import AuditLog
        self.db.session.expire_all()
        return [(row.action, row.detail) for row in self.db.session.query(AuditLog)
                .filter(AuditLog.target_type == 'issue_target_approval').order_by(AuditLog.id).all()]

    def card_post(self, who, path='', **form):
        data = {'approval_connection_id': str(self.connection.id), 'approval_target_ref': SECURITY}
        data.update(form)
        client = self.client_for(self.people[who])
        return client, client.post(CARD + path, data=data)

    # -- the Project page ----------------------------------------------------------------------------------------

    def page(self, who):
        response = self.client_for(self.people[who]).get(f'/project/{self.project_id}')
        self.assertEqual(response.status_code, 200, who)
        return html.unescape(response.get_data(as_text=True))

    def section(self, who):
        page = self.page(who)
        start = page.index('data-issue-binding-section')
        end = page.index('id="issueBindingForm"') if 'id="issueBindingForm"' in page else len(page)
        return page[start:end]

    def picker(self, who='owner'):
        """[(value, label, selected)] of the owner's select."""
        section = self.section(who)
        select = section[section.index('name="binding_pick"'):]
        select = select[:select.index('</select>')]
        found = []
        for match in re.finditer(r'<option([^>]*)>(.*?)</option>', select, re.S):
            attrs, label = match.groups()
            found.append((re.search(r'value="([^"]*)"', attrs).group(1), re.sub(r'\s+', ' ', label).strip(),
                          ' selected' in attrs))
        return found

    def pick(self, who, value, **form):
        client = self.client_for(self.people[who])
        data = {'binding_pick': value}
        data.update(form)
        return client.post(f'/project/{self.project_id}/issue-tracker/owner-pick', data=data, headers=JSON)

    def post_form(self, who, path='', *, ref=SECURITY, **form):
        data = {'binding_connection_id': str(self.connection.id), 'binding_target_ref': ref, 'binding_enabled': '1'}
        data.update(form)
        client = self.client_for(self.people[who])
        return client.post(f'/project/{self.project_id}/issue-tracker{path}', data=data, headers=JSON)


class ListAuthorityTest(ApprovalCase):

    def test_admin_and_sec_admin_approve_validate_first_and_the_audit_row_is_in_the_entry(self):
        for who, ref in (('admin', SECURITY), ('sec_admin', 'team/ops')):
            self.answer(ref)
            client, response = self.card_post(who, approval_target_ref=ref, approval_note='Security backlog')
            self.assertEqual(response.status_code, 302, who)
            self.assertTrue(response.headers['Location'].endswith(FEATURES + '#approved-targets'), who)
            self.assertIn(('success', 'Target approved: project owners can now choose it.'), self.flashes(client))
        self.assertEqual(self.entries(), [(SECURITY, 'Security backlog'), ('team/ops', 'Security backlog')])
        from models.native import NativeIssueTargetApproval
        first = self.db.session.query(NativeIssueTargetApproval).order_by(NativeIssueTargetApproval.id).first()
        self.assertEqual((first.created_by_id, first.target_name), (self.admin.id, f'Team / {SECURITY}'))
        actions = [action for action, _detail in self.approval_audits()]
        self.assertEqual(actions, ['issue_target_approval_create'] * 2)
        self.assertIn(SECURITY, self.approval_audits()[0][1])
        self.assertIn('validation ok', self.approval_audits()[0][1])

    def test_nobody_else_writes_the_list_and_no_tracker_is_asked(self):
        entry = self.approve()
        for who in ('owner', 'maintainer', 'developer', 'viewer'):
            for path in ('', '/validate', f'/{entry.id}/delete'):
                _client, response = self.card_post(who, path)
                self.assertEqual(response.status_code, 403, (who, path))
        self.assertEqual(self.entries(), [(SECURITY, None)])
        self.assertEqual(self.approval_audits(), [])
        self.assertEqual(self.rec.calls, [])
        response = self.app.test_client().post(CARD, data={'approval_target_ref': SECURITY})
        self.assertEqual(response.status_code, 302, 'a person who is not signed in goes to the sign-in')
        self.assertIn('login', response.headers['Location'])

    def test_a_definite_refusal_is_not_approved(self):
        self.answer(SECURITY, status=404)
        client, response = self.card_post('admin')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.entries(), [])
        self.assertEqual(self.approval_audits(), [])
        category, message = self.flashes(client)[0]
        self.assertEqual(category, 'danger')
        self.assertTrue(message.startswith('Not approved: '))
        self.assertNotIn('404 Project Not Found', message, "the tracker's own words never reach the page")
        self.answer(SECURITY, issues=False)
        self.card_post('admin')
        self.assertEqual(self.entries(), [], 'a project that refuses issues is not approved either')

    def test_validate_checks_and_stores_nothing(self):
        self.answer(SECURITY)
        client, response = self.card_post('sec_admin', '/validate')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.flashes(client), [('success', 'The target exists and takes issues.')])
        self.assertEqual(self.entries(), [])
        self.assertEqual(self.approval_audits(), [])
        self.assertEqual(self.rec.paths(), [('GET', api_path(SECURITY))])

    def test_a_malformed_target_a_second_copy_and_a_connection_without_issues(self):
        client, response = self.card_post('admin', approval_target_ref='not a path')
        self.assertIn('A GitLab target is a project path', self.flashes(client)[0][1])
        self.assertEqual(self.rec.calls, [])
        self.approve(SECURITY)
        client, response = self.card_post('admin', approval_target_ref=SECURITY.upper())
        self.assertIn('This target is already on the approved list.', self.flashes(client)[0][1])
        self.assertEqual(len(self.entries()), 1)
        self.connection.issues_enabled = False
        self.db.session.commit()
        client, response = self.card_post('admin', approval_target_ref='team/other')
        self.assertIn('This connection cannot take issues', self.flashes(client)[0][1])
        self.assertEqual(self.rec.calls, [])

    def test_remove_audits_and_changes_no_binding(self):
        entry = self.approve()
        self.bind(SECURITY)
        client, response = self.card_post('admin', f'/{entry.id}/delete')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.entries(), [])
        self.assertEqual([a for a, _d in self.approval_audits()], ['issue_target_approval_delete'])
        self.assertEqual(self.binding().target_ref, SECURITY, 'removing an approval leaves the binding')
        self.assertEqual(self.binding_audits(), [])
        client, response = self.card_post('admin', f'/{entry.id}/delete')
        self.assertEqual(self.flashes(client)[-1], ('warning', 'That target is not on the approved list.'))

    def test_a_failing_audit_leaves_no_entry_and_no_removal(self):
        self.answer(SECURITY)
        with patch('utils.audit.log_action', side_effect=RuntimeError('audit down')):
            client, _response = self.card_post('admin')
        self.assertEqual(self.entries(), [], 'the entry and its audit row commit together')
        self.assertIn('could not be approved (reference ', self.flashes(client)[0][1])
        entry = self.approve()
        with patch('utils.audit.log_action', side_effect=RuntimeError('audit down')):
            self.card_post('admin', f'/{entry.id}/delete')
        self.assertEqual(self.entries(), [(SECURITY, None)])

    def test_the_card_is_drawn_for_the_two_roles_with_who_uses_what(self):
        self.approve(SECURITY, note='Security backlog', name='Team / security', by=self.admin)
        self.bind(SECURITY)
        for who in ('admin', 'sec_admin'):
            page = html.unescape(self.client_for(self.people[who]).get(FEATURES).get_data(as_text=True))
            card = page[page.index('data-approved-targets'):]
            self.assertIn(SECURITY, card, who)
            self.assertIn('Security backlog', card, who)
            self.assertIn('1 project', card, who)
            self.assertIn('data-approval-remove', card, who)
            self.assertIn('data-approval-action="approve"', card, who)
            self.assertIn('data-confirm-message=', card, who)
        source = (ROOT / 'templates' / 'config' / 'partials' / 'issue_target_approvals.html').read_text()
        self.assertNotRegex(source, r'#[0-9a-fA-F]{3,6}\b')
        self.assertNotIn('<script', source)
        self.assertNotRegex(source, r'\son[a-z]+=')
        picker = (ROOT / 'templates' / 'projects' / '_issue_owner_picker.html').read_text()
        self.assertNotIn('<script', picker)
        self.assertNotRegex(picker, r'#[0-9a-fA-F]{3,6}\b')
        self.assertIn('form="issueBindingForm"', picker)


class PickerTest(ApprovalCase):

    def test_an_owner_is_offered_the_default_the_repository_and_the_approved_targets_only(self):
        other = self.make_connection(name='Other GitLab', host='gitlab.other.example')
        off = self.make_connection(name='Switched off', host='off.example.com', enabled=False)
        self.approve(SECURITY, note='Security backlog')
        self.approve('team/ops')
        self.approve('x/y', connection=off)           # its connection takes no issues: not offered
        offered = self.picker('owner')
        self.assertEqual([value.split(':')[0] for value, _l, _s in offered], ['default', 'repository', 'approved',
                                                                              'approved'])
        labels = [label for _v, label, _s in offered]
        self.assertEqual(labels[0], 'Use the default for this project')
        self.assertEqual(labels[1], "This project's repository: gitlab.example.com › grp/app")
        self.assertEqual(labels[2], 'Company GitLab › team/ops')
        self.assertEqual(labels[3], f'Company GitLab › {SECURITY} — Security backlog')
        self.assertEqual([s for _v, _l, s in offered], [True, False, False, False], 'no row: the default is chosen')
        section = self.section('owner')
        self.assertNotIn('name="binding_target_ref"', section)
        self.assertNotIn('name="binding_connection_id"', section)
        self.assertNotIn('x/y', section)
        self.assertNotIn(other.host, section)

    def test_admin_and_sec_admin_keep_the_full_form(self):
        self.approve()
        for who in ('admin', 'sec_admin'):
            section = self.section(who)
            self.assertIn('name="binding_target_ref"', section, who)
            self.assertNotIn('name="binding_pick"', section, who)

    def test_the_select_follows_the_row_and_marks_one_off_the_list(self):
        entry = self.approve(SECURITY)
        row = self.bind(REPOSITORY)
        chosen = [value for value, _l, selected in self.picker() if selected]
        self.assertEqual(chosen, ['repository'])
        row.target_ref = SECURITY
        self.db.session.commit()
        chosen = [value for value, _l, selected in self.picker() if selected]
        self.assertEqual(chosen, [f'approved:{entry.id}'])
        self.assertNotIn('data-off-list', self.section('owner'))
        row.target_ref = 'someone/else'
        self.db.session.commit()
        offered = self.picker()
        self.assertEqual([(v, s) for v, _l, s in offered if s], [('keep', True)])
        self.assertIn('Company GitLab › someone/else (not on the approved list)', [l for _v, l, _s in offered])

    def test_a_row_off_the_list_keeps_working_and_is_marked_for_everyone_who_sees_it(self):
        self.bind('someone/else')
        for who in ('owner', 'maintainer', 'sec_admin', 'admin'):
            section = self.section(who)
            self.assertIn('data-off-list', section, who)
            self.assertIn('Not on the approved list', section, who)
        decision = self.decision('someone/else')
        self.assertTrue(decision.allowed, 'creation_decision does not read the list')
        self.assertEqual(decision.connection_id, self.connection.id)
        self.approve('someone/else')
        self.assertNotIn('data-off-list', self.section('owner'))
        self.assertNotIn('data-off-list', self.section('admin'))

    def test_the_repository_row_is_not_marked(self):
        self.bind(REPOSITORY)
        self.assertNotIn('data-off-list', self.section('sec_admin'))
        self.assertNotIn('Not on the approved list', self.section('owner'))

    def test_the_sentence_under_the_select_says_what_the_default_gives(self):
        section = self.section('owner')
        self.assertIn('Without a target of its own this project uses its repository: Company GitLab › grp/app.',
                      section)
        self.auto(False)
        self.assertIn('Without a target of its own this project has no target. Automatic targets are off',
                      self.section('owner'))
        self.auto(True)
        self.db.session.add(self.installation_row('inst/target'))
        self.db.session.commit()
        self.assertIn('uses the installation default: Company GitLab › inst/target.', self.section('owner'))

    def installation_row(self, ref):
        from models.native import NativeIssueTrackerBinding
        return NativeIssueTrackerBinding(scope_type='installation', connection_id=self.connection.id, target_ref=ref,
                                         enabled=True)

    def test_picking_the_repository_saves_a_row_equal_to_the_automatic_target(self):
        automatic = self.resolved().offered()
        self.answer(REPOSITORY)
        response = self.pick('owner', 'repository')
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertTrue(body['ok'])
        self.assertIn('Target saved and validated.', body['message'])
        row = self.binding()
        self.assertEqual((row.connection_id, row.target_ref, row.scope_type),
                         (automatic.connection.id, automatic.ref, 'project'))
        self.assertTrue(self.decision(REPOSITORY).allowed)
        resolved = self.resolved()
        self.assertEqual((resolved.layer, resolved.target.source), ('project', 'binding'), 'it shows as Chosen here')
        (action, detail), = self.binding_audits()
        self.assertEqual(action, 'issue_binding_create')
        self.assertIn('owner chose the project repository', detail)
        self.assertIn('data-owner-picker', body['html'])

    def test_picking_an_approved_target_saves_a_row_on_it(self):
        entry = self.approve(SECURITY, note='Security backlog')
        self.answer(SECURITY)
        response = self.pick('owner', f'approved:{entry.id}')
        self.assertTrue(response.get_json()['ok'], response.get_json())
        row = self.binding()
        self.assertEqual((row.connection_id, row.target_ref), (self.connection.id, SECURITY))
        self.assertEqual(self.rec.paths(), [('GET', api_path(SECURITY))])
        (action, detail), = self.binding_audits()
        self.assertEqual(action, 'issue_binding_create')
        self.assertIn(f'owner chose approved target #{entry.id}', detail)
        # Changing it again is an update; the chosen option is the selected one.
        other = self.approve('team/ops')
        self.answer('team/ops')
        self.assertTrue(self.pick('owner', f'approved:{other.id}').get_json()['ok'])
        self.assertEqual(self.binding().target_ref, 'team/ops')
        self.assertEqual([a for a, _d in self.binding_audits()], ['issue_binding_create', 'issue_binding_update'])
        self.assertEqual([v for v, _l, s in self.picker() if s], [f'approved:{other.id}'])

    def test_picking_the_default_removes_the_row_and_the_page_shows_the_layer_underneath(self):
        self.db.session.add(self.installation_row('inst/target'))
        self.bind(SECURITY)
        self.db.session.commit()
        response = self.pick('owner', 'default')
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertTrue(body['ok'])
        self.assertIsNone(self.binding())
        self.assertEqual([a for a, _d in self.binding_audits()], ['issue_binding_delete'])
        self.assertIn('From installation default', body['html'])
        self.assertIn('inst/target', body['html'])
        self.assertEqual(self.rec.calls, [])
        again = self.pick('owner', 'default').get_json()
        self.assertTrue(again['ok'])
        self.assertIn('already uses its default', again['message'])
        self.assertEqual([a for a, _d in self.binding_audits()], ['issue_binding_delete'], 'nothing more written')

    def test_keeping_the_row_off_the_list_changes_nothing(self):
        row = self.bind('someone/else')
        before = (row.id, row.target_ref)
        response = self.pick('owner', 'keep')
        self.assertTrue(response.get_json()['ok'])
        self.assertEqual((self.binding().id, self.binding().target_ref), before)
        self.assertEqual(self.binding_audits(), [])
        self.assertEqual(self.rec.calls, [])

    def test_a_value_the_select_does_not_offer_is_forbidden_and_writes_nothing(self):
        self.address(None)          # no repository address now: that option is not offered either
        for value in ('repository', 'approved:999999', 'approved:abc', 'approved:', 'bogus', ''):
            with self.subTest(value=value):
                self.assertEqual(self.pick('owner', value).status_code, 403, value)
        self.assertIsNone(self.binding())
        self.assertEqual(self.binding_audits(), [])
        self.assertEqual(self.rec.calls, [])

    def test_an_entry_whose_connection_takes_no_issues_is_refused_as_a_form_error(self):
        off = self.make_connection(name='Switched off', host='off.example.com', enabled=False)
        entry = self.approve('team/ops', connection=off)
        response = self.pick('owner', f'approved:{entry.id}')
        self.assertEqual(response.status_code, 400)
        self.assertIsNone(self.binding())
        self.assertEqual(self.rec.calls, [])

    def test_a_maintainer_and_a_developer_cannot_pick(self):
        for who in ('maintainer', 'developer'):
            response = self.pick(who, 'default')
            self.assertEqual(response.status_code, 302, who)
        self.assertEqual(self.rec.calls, [])


class ServerRuleTest(ApprovalCase):
    """The select is only the form: every route that takes a connection and a target from an owner checks them."""

    def test_an_owner_posting_a_target_outside_the_list_is_forbidden_on_save_validate_and_check_workflow(self):
        jira = self.make_connection(name='Acme Jira', host='acme.atlassian.net', provider='jira', edition='cloud',
                                    auth_kind='basic_email_token')
        for path, connection, ref in (('', self.connection, 'someone/else'), ('/validate', self.connection, 'x/y'),
                                      ('/check-workflow', jira, 'SEC'), ('', jira, 'SEC')):
            with self.subTest(path=path, ref=ref):
                response = self.post_form('owner', path, ref=ref, binding_connection_id=str(connection.id))
                self.assertEqual(response.status_code, 403, (path, ref))
                body = response.get_json()
                self.assertFalse(body['ok'])
                self.assertIn('Not allowed: an owner can choose', body['message'])
        self.assertIsNone(self.binding())
        self.assertEqual(self.binding_audits(), [])
        self.assertEqual(self.rec.calls, [], 'the tracker was not asked')

    def test_an_owner_may_post_the_repository_or_an_approved_target(self):
        self.approve(SECURITY)
        self.answer(REPOSITORY)
        response = self.post_form('owner', ref=REPOSITORY)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.binding().target_ref, REPOSITORY)
        self.answer(SECURITY)
        response = self.post_form('owner', ref=SECURITY, binding_labels='team a')
        self.assertEqual(response.status_code, 200)
        row = self.binding()
        self.assertEqual(row.target_ref, SECURITY)
        self.assertIsNone(row.labels, 'an owner chooses a target; the labels are an administrator refinement')

    def test_an_admin_and_a_sec_admin_post_outside_the_list_as_before(self):
        for who in ('admin', 'sec_admin'):
            self.answer('someone/else')
            response = self.post_form(who, ref='someone/else')
            self.assertEqual(response.status_code, 200, who)
            self.assertTrue(response.get_json()['ok'], who)
        self.assertEqual(self.binding().target_ref, 'someone/else')
        self.assertEqual([a for a, _d in self.binding_audits()], ['issue_binding_create', 'issue_binding_update'])

    def test_a_form_error_is_still_the_form_s_own_for_an_owner(self):
        response = self.post_form('owner', ref='not a path')
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.rec.calls, [])

    def test_removing_an_approval_leaves_the_binding_and_the_owner_cannot_pick_it_again(self):
        entry = self.approve(SECURITY)
        self.answer(SECURITY)
        self.assertTrue(self.pick('owner', f'approved:{entry.id}').get_json()['ok'])
        self.client_for(self.admin).post(f'{CARD}/{entry.id}/delete')
        self.assertEqual(self.binding().target_ref, SECURITY)
        self.assertTrue(self.decision(SECURITY).allowed)
        self.assertIn('data-off-list', self.section('owner'))
        self.assertEqual(self.pick('owner', f'approved:{entry.id}').status_code, 403)
        self.assertEqual(self.post_form('owner', ref=SECURITY).status_code, 403)
        self.assertEqual(self.binding().target_ref, SECURITY)

    def test_existing_links_never_move(self):
        from models.dashboard import IssueLink
        entry = self.approve(SECURITY)
        link_id = self.link(self.finding('old'), project_ref=REPOSITORY)
        self.db.session.get(IssueLink, link_id).connection_id = self.connection.id
        self.db.session.commit()

        def snapshot():
            self.db.session.expire_all()
            row = self.db.session.get(IssueLink, link_id)
            return row.connection_id, row.tracker_project_ref, row.issue_number, row.link_state

        before = snapshot()
        self.answer(SECURITY)
        self.assertTrue(self.pick('owner', f'approved:{entry.id}').get_json()['ok'])
        self.assertEqual(snapshot(), before)
        self.client_for(self.admin).post(f'{CARD}/{entry.id}/delete')
        self.assertEqual(snapshot(), before)
        self.assertTrue(self.pick('owner', 'default').get_json()['ok'])
        self.assertEqual(snapshot(), before)


class PreviewMarkTest(ApprovalCase):

    def tbody(self, project_id):
        page = html.unescape(self.client_for(self.admin).get(PREVIEW).get_data(as_text=True))
        start = page.index(f'data-project="{project_id}"')
        return page[start:page.index('</tr>', start)]

    def test_chosen_here_target_not_approved(self):
        self.bind('someone/else')
        row = self.tbody(self.project_id)
        self.assertIn('data-off-list', row)
        self.assertIn('Chosen here (target not approved)', row)
        self.assertIn('Target not on the approved list', row)
        self.approve('someone/else')
        row = self.tbody(self.project_id)
        self.assertNotIn('data-off-list', row)
        self.assertNotIn('(target not approved)', row)
        self.assertIn('Chosen here', row)

    def test_a_row_on_the_projects_own_repository_is_not_marked(self):
        self.bind(REPOSITORY)
        self.assertNotIn('data-off-list', self.tbody(self.project_id))

    def test_only_a_project_row_is_marked(self):
        other = self.other_project('plain', 'https://gitlab.example.com/grp/plain')
        self.assertNotIn('data-off-list', self.tbody(other))
        self.assertIn('Automatic', self.tbody(other))


class StatementBudgetTest(ApprovalCase):
    """The picker, the card and the preview's mark read a fixed number of statements: more approvals or more Projects add
    none (one call is made first, unmeasured, so the settings cache is warm in both measurements)."""
    # Measured on the VM (2026-10-25), the settings cache's own reads left out: the owner's section 19 (the Project, its
    # row, the access checks, the connections, the approvals, the Project's addresses twice: once for its repository and
    # once under the resolution that ignores its own row), the card 4, the preview 9 with one Project row and one
    # Project without a row.
    PICKER_CEILING = 19
    CARD_CEILING = 4
    PREVIEW_CEILING = 9

    def count(self, call):
        call()
        self.db.session.expire_all()
        with sql_counter.statements(self.db.engine) as seen:
            call()
        return [s for s in seen if 'FROM system_setting' not in s]

    def test_the_owner_s_picker_does_not_read_more_for_more_approvals(self):
        from routes.issue_bindings import section_context
        self.bind('someone/else')
        self.approve(SECURITY)
        small = self.count(lambda: section_context(self.project_id, self.people['owner']))
        for number in range(12):
            self.approve(f'team/more-{number}')
        large = self.count(lambda: section_context(self.project_id, self.people['owner']))
        self.assertLessEqual(len(small), self.PICKER_CEILING, '\n'.join(s[:100] for s in small))
        self.assertEqual(len(large), len(small), 'the count does not grow with the approvals')

    def test_the_card_does_not_read_more_for_more_entries(self):
        from routes.issue_target_approvals import approved_card
        self.approve(SECURITY)
        small = self.count(lambda: approved_card(self.admin))
        for number in range(12):
            self.approve(f'team/more-{number}')
        self.bind('team/more-3')
        large = self.count(lambda: approved_card(self.admin))
        self.assertLessEqual(len(small), self.CARD_CEILING, '\n'.join(s[:100] for s in small))
        self.assertEqual(len(large), len(small))

    def test_the_preview_mark_adds_one_statement_and_none_per_project(self):
        from services import issue_target_preview_service as preview
        self.bind('someone/else')
        # One Project without a row of its own is in the baseline: the first one makes the resolution read the addresses
        # (two statements) and the host, which is a step, not growth.
        self.other_project('baseline', 'https://gitlab.example.com/grp/baseline')
        small = self.count(preview.build)
        for number in range(30):
            self.other_project(f'more-{number:03d}', f'https://gitlab.example.com/more/p{number}')
            if number % 3 == 0:
                from models.native import NativeIssueTrackerBinding, NativeProject
                project = self.db.session.query(NativeProject).filter_by(name=f'more-{number:03d}').one()
                self.db.session.add(NativeIssueTrackerBinding(project_id=project.id, connection_id=self.connection.id,
                                                              target_ref=f'row/{number}', enabled=True))
        self.db.session.commit()
        large = self.count(preview.build)
        self.assertLessEqual(len(small), self.PREVIEW_CEILING, '\n'.join(s[:100] for s in small))
        self.assertEqual(len(large), len(small), 'the count does not grow with the Projects')
        self.assertTrue(any('n_issue_target_approval' in s for s in small), 'the approved pairs are read once')
        self.assertEqual(len([s for s in small if 'n_issue_target_approval' in s]), 1)


if __name__ == '__main__':
    unittest.main()
