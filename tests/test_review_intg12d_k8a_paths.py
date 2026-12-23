"""Review of INTG-12 part D (branch review/intg12d): K8 a, one test per path that reads a tracker or acts on a group.

K8 a: nothing that reads a tracker (the poll, Check now, a webhook, the 20-minute sweep) or syncs a group ever changes
a finding. The poll and Check now are covered by part D's own tests; these add the webhook, the sweep with the issue
closed by hand, and the group sync itself (close, reopen, K60 move) with a snapshot of every finding column taken
before and after. They pass on the reviewed commit and pin it.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg09_webhook_support import PROJECT, gitlab_issue_body
from tests.test_intg_09_webhooks import _DispatchCase
from tests.test_intg_12_group_lifecycle import LifecycleCase


def snapshot(db):
    """Every column of every finding, by id."""
    from models.native import NativeFinding
    db.session.expire_all()
    columns = [column.key for column in NativeFinding.__table__.columns]
    return {row.id: tuple(getattr(row, name) for name in columns) for row in db.session.query(NativeFinding).all()}


class GroupSyncWritesNoFindingTest(LifecycleCase):

    def test_close_reopen_and_move_leave_every_finding_column_alone(self):
        group_id, (first, second) = self.group_with_issue()
        self.close_finding(first)
        self.close_finding(second)
        from utils.async_sync import trigger_finding_sync
        trigger_finding_sync(first)
        before = snapshot(self.db)
        self.deliver()                                              # close
        self.assertEqual(self.group_row(group_id).state, 'closed')
        self.assertEqual(snapshot(self.db), before)
        newer = self.sca_finding(cve='CVE-2021-9999')
        self.run_rules()
        self.deliver()
        self.reopen_finding(first)
        trigger_finding_sync(first)
        before = snapshot(self.db)
        self.deliver()                                              # K60: the reopened member moves to the new group
        self.assertEqual(snapshot(self.db), before)
        self.assertIn(first, self.members(self.groups()[1].id))
        self.close_finding(first)
        self.close_finding(newer)
        trigger_finding_sync(first)
        self.deliver()
        self.reopen_finding(newer)
        trigger_finding_sync(newer)
        before = snapshot(self.db)
        self.deliver()                                              # reopen
        self.assertEqual(snapshot(self.db), before)
        self.assertEqual(self.group_link(self.groups()[1].id).status, 'opened')

    def test_the_sweep_and_the_delivery_with_the_issue_closed_by_hand_change_no_finding_and_write_no_tracker(self):
        from models.dashboard import IssueLink
        from services import issue_sync_service
        group_id, _findings = self.group_with_issue()
        self.db.session.query(IssueLink).filter_by(group_id=group_id).update(
            {'tracker_state': 'closed', 'tracker_state_source': 'poll'})
        self.db.session.commit()
        before, writes = snapshot(self.db), len(self.tracker.calls)
        issue_sync_service.sync_issue_status(self.app)
        self.deliver()
        self.assertEqual(snapshot(self.db), before)
        self.assertEqual(len(self.tracker.calls), writes)
        self.assertEqual(self.group_row(group_id).state, 'open')


class WebhookReadsAGroupIssueTest(_DispatchCase):

    def test_a_webhook_for_a_groups_issue_writes_only_the_link(self):
        from models.dashboard import IssueLink
        from models.native import NativeIssueGroup, NativeIssueGroupMember
        first, second = self.finding('a'), self.finding('b')
        group = NativeIssueGroup(project_id=self.project_id, group_key='k' * 64, component_name='log4j-core',
                                 component_version='2.14.1', state='open', member_count=2)
        self.db.session.add(group)
        self.db.session.flush()
        for finding_id in (first, second):
            self.db.session.add(NativeIssueGroupMember(group_id=group.id, finding_id=finding_id))
        link = IssueLink(group_id=group.id, tracker_type='gitlab', issue_number='142', tracker_project_ref=PROJECT,
                         status='opened', link_state='linked', connection_id=self.connection.id,
                         issue_url=f'https://gitlab.example.com/{PROJECT}/-/issues/142')
        self.db.session.add(link)
        self.db.session.commit()
        link_id, group_id = link.id, group.id
        self.gitlab.issues[(PROJECT, '142')] = 'closed'
        before = snapshot(self.db)
        self.deliver(gitlab_issue_body(142, state='closed'), webhook_id='w-group')
        counts, _outcome = self.dispatch()
        self.assertEqual(counts['processed'], 1, counts)
        self.db.session.expire_all()
        row = self.db.session.get(IssueLink, link_id)
        self.assertEqual((row.tracker_state, row.tracker_state_source, row.status), ('closed', 'webhook', 'opened'))
        self.assertEqual(snapshot(self.db), before)
        self.assertEqual(self.db.session.get(NativeIssueGroup, group_id).state, 'open')
        self.assertEqual([r for r in self.gitlab.requests if r[0] != 'GET'], [])


if __name__ == '__main__':
    unittest.main()
