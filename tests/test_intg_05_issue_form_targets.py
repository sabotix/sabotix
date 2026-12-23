"""INTG-05 part A: the finding page's Create issue form and the bulk action offer the bound target only (K16 a).

- With a binding the form carries its one target and nothing else (no tracker list, no free path); the server opens
  the issue there, and refuses any other target from anyone, an administrator included.
- Without a binding the bridge's legacy targets are offered with a "Legacy target" chip; a person who may bind gets a
  link to the project's settings. With nothing to offer the button is disabled; the owner gets "Bind a target".
- The bulk action takes the project's bound target and skips findings whose project has another.
- Existing issue links never read the binding (D19): a link opened in another project keeps syncing there.

GitLab is faked at `requests` (tests/intg02c_support.py) and at `Session.send` (validation); nothing leaves the process.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.intg02c_support import PROJECT, FakeGitLab  # noqa: E402
from tests.intg05_support import BindingCase  # noqa: E402


class FormTest(BindingCase):

    def setUp(self):
        super().setUp()
        self.gitlab = FakeGitLab().install(self)
        self.gitlab.projects.update({PROJECT, 'grp/bound', 'other/team', 'grp/legacy'})

    def page(self, who, finding_id):
        return self.client_for(self.people[who]).get(f'/finding/{finding_id}').get_data(as_text=True)

    def post(self, who, finding_id, **form):
        client = self.client_for(self.people[who])
        data = {'title': 'T', 'description': 'B'}
        data.update(form)
        return client, client.post(f'/finding/{finding_id}/issue', data=data)

    def created(self):
        return [r for r in self.gitlab.requests if r[0] == 'POST']

    def test_a_bound_project_offers_its_target_only(self):
        self.bind('grp/bound')
        fid = self.finding()
        for who in ('developer', 'admin'):
            page = self.page(who, fid)
            self.assertIn('data-issue-target-state="binding"', page)
            self.assertIn('name="issue_target" value="gitlab::grp/bound"', page)
            self.assertIn('Bound target', page)
            self.assertNotIn('name="project_path"', page)
            self.assertNotIn('name="tracker_type"', page)
            self.assertNotIn('id="issueTargetSelect"', page)

    def test_a_binding_on_another_connection_is_offered_without_a_limit(self):
        # Since INTG-03 C2 the form no longer says issues open only on the legacy GitLab address.
        other = self.make_connection(name='Other GitLab', host='gitlab.other.example')
        self.bind('grp/bound', connection=other)
        fid = self.finding()
        page = self.page('developer', fid)
        self.assertIn('data-issue-target-state="binding"', page)
        self.assertIn('gitlab.other.example', page)
        self.assertNotIn('data-issue-target-state="not_yet"', page)
        self.assertNotIn('cannot open issues yet', page)

    def test_the_issue_opens_in_the_bound_target(self):
        self.bind('grp/bound')
        fid = self.finding()
        self.post('developer', fid, issue_target='gitlab::grp/bound')
        (create,) = self.created()
        self.assertIn('/projects/grp%2Fbound/issues', create[1])
        self.assertEqual(self.link_of(fid).tracker_project_ref, 'grp/bound')

    def test_nobody_types_another_target(self):
        self.bind('grp/bound')
        for who in ('developer', 'owner', 'sec_admin', 'admin'):
            fid = self.finding(f'by {who}')
            client, response = self.post(who, fid, tracker_type='gitlab', project_path='other/team')
            self.assertEqual(response.status_code, 302)
            self.assertEqual(self.flashes(client)[0][0], 'danger', who)
            # The bridge's target is not the binding's either.
            self.post(who, fid, issue_target=f'gitlab::{PROJECT}')
            self.assertIsNone(self.link_of(fid), who)
        self.assertEqual(self.created(), [])

    def test_a_disabled_binding_offers_nothing(self):
        self.bind('grp/bound', enabled=False)
        fid = self.finding()
        # The Create issue capability asks the same question the server does (tests/test_intg_05_create_issue_gate.py):
        # a disabled binding offers nothing, so the button and its form are not drawn.
        page = self.page('owner', fid)
        self.assertNotIn('id="createIssueModal"', page)
        self.assertNotIn('data-bs-target="#createIssueModal"', page)
        self.post('owner', fid, issue_target='gitlab::grp/bound')
        self.assertEqual(self.created(), [])

    def test_the_bridge_s_target_carries_the_legacy_chip(self):
        fid = self.finding()
        developer = self.page('developer', fid)
        self.assertIn('data-issue-target-state="legacy"', developer)
        self.assertIn(f'name="issue_target" value="gitlab::{PROJECT}"', developer)
        self.assertIn('Legacy target', developer)
        self.assertNotIn("Bind it as the project&#39;s target", developer)
        owner = self.page('owner', fid)
        self.assertIn(f'/project/{self.project_id}#issue-tracker', owner)
        self.post('developer', fid, issue_target=f'gitlab::{PROJECT}')
        self.assertEqual(self.link_of(fid).tracker_project_ref, PROJECT)

    def test_nothing_to_offer(self):
        from models.native import NativeEnvironment
        env = self.db.session.get(NativeEnvironment, self.environment_id)
        env.source_code_management_uri = None
        self.db.session.commit()
        fid = self.finding()
        developer = self.page('developer', fid)
        self.assertIn('data-issue-target-state="none"', developer)
        self.assertIn('No issue tracker target is bound to this project.', developer)
        self.assertNotIn('Bind a target', developer)
        self.assertIn('Bind a target', self.page('owner', fid))

    def test_the_bulk_action_takes_the_bound_target(self):
        from services.issue_delivery_service import DESTINATION, EVENT_CREATE
        self.bind('grp/bound')
        fids = [self.finding('a'), self.finding('b')]
        client = self.client_for(self.people['developer'])
        client.post('/projects/bulk', data={'action': 'create_issue', 'finding_ids': json.dumps(fids),
                                            'project_id': str(self.project_id), 'project_path': 'other/team'})
        self.assertEqual(self.rows(destination=DESTINATION, event_type=EVENT_CREATE), [])
        client.post('/projects/bulk', data={'action': 'create_issue', 'finding_ids': json.dumps(fids),
                                            'project_id': str(self.project_id)})
        rows = self.rows(destination=DESTINATION, event_type=EVENT_CREATE)
        self.assertEqual(sorted(row.aggregate_id for row in rows), sorted(fids))
        self.assertTrue(all('grp/bound' in (row.payload_json or '') for row in rows))

    def test_the_project_page_bulk_field_is_read_only_with_the_bound_target(self):
        self.bind('grp/bound')
        page = self.client_for(self.admin).get(f'/project/{self.project_id}').get_data(as_text=True)
        self.assertRegex(page, r'id="bulkProjectPath"\s+value="grp/bound"[^>]*readonly')


class ExistingLinksTest(BindingCase):
    """D19: a binding decides where the next issue goes; a linked issue keeps syncing where it was opened."""

    def test_a_link_outside_the_binding_keeps_syncing(self):
        from models.native import NativeFinding
        from services.issue_sync_service import sync_single_finding
        gitlab = FakeGitLab().install(self)
        self.use_fake_findings_service()
        self.bind('grp/bound')
        fid = self.finding()
        self.link(fid, project_ref='grp/legacy', number='7')
        gitlab.projects.add('grp/legacy')
        gitlab.issues[('grp/legacy', '7')] = 'opened'
        finding = self.db.session.get(NativeFinding, fid)
        finding.active = False
        finding.false_p = True
        self.db.session.commit()
        sync_single_finding(self.app, fid)
        self.assertEqual(gitlab.issues[('grp/legacy', '7')], 'closed')
        self.assertFalse(any('grp%2Fbound' in r[1] for r in gitlab.requests))


if __name__ == '__main__':
    unittest.main()
