"""Review of INTG-12 as a whole (branch review/intg12final): the comment that announces a new group member has no gate.

Part A's review (F1) gave a staged creation a delivery gate (`delivery_gate`, `group_delivery_gate`): the installation
switch, the rule, a person's exclusion. Part C stages one more obligation from the engine, `issue_comment:group:<g>:<f>`
(`stage_issue_group_member_comment`), and `deliver_group_comment` posts it after `comment_target` alone; no gate is
read. The row waits in the outbox for as long as the group's issue is being created, or the tracker is paced or
failing (five attempts over about three hours), so the person's decision can come in the window:

  - a person excludes the finding ("do not open issues for this finding automatically", plan §3.5) after it joined
    and before the comment went out: the comment names its CVE, severity and title on the tracker anyway, while the
    group's own creation leaves such a member out of the body (`group_delivery_gate`'s `held`);
  - the installation switch goes off in the window: the plan makes it the stop for everything the engine staged.

The tests state the gate: after the decision, no comment about the finding reaches the tracker.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.test_intg_12_group_lifecycle import LifecycleCase


class MemberCommentGateTest(LifecycleCase):

    def staged_late_member(self):
        """A group with its issue open; a third finding joins and its announcing comment is staged, not yet
        delivered. Returns (group id, the late finding)."""
        group_id, _members = self.group_with_issue()
        late = self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-7777')
        self.run_rules()
        self.assertIn(late, self.members(group_id))
        self.assertEqual(len(self.comment_rows()), 1, 'the comment is owed')
        return group_id, late

    def announcements(self, late):
        return [c for c in self.tracker.comments() if 'CVE-2021-7777' in c]

    def test_a_finding_a_person_excluded_after_it_joined_is_not_announced(self):
        from services import issue_rule_service
        _group_id, late = self.staged_late_member()
        self.assertTrue(issue_rule_service.exclude_finding(late, self.user('developer')))
        self.deliver()
        self.assertEqual(self.announcements(late), [],
                         'the comment named a finding the person had excluded from automatic issues')

    def test_the_switch_turned_off_stops_the_staged_member_comment(self):
        _group_id, late = self.staged_late_member()
        self.settings.set('ISSUE_RULES_ENABLED', 'false')
        self.deliver()
        self.assertEqual(self.announcements(late), [],
                         'the comment went out with the installation switch off')


if __name__ == '__main__':
    unittest.main()
