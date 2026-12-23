"""Review of INTG-12 as a whole (branch review/intg12final): what a creation that never succeeds leaves behind, and
the one place a member is moved without the announcement every other path stages.

N1 (group): `deliver_group_creation` dead-letters after five attempts and closes the group without an issue
(`_close_group_without_issue(..., free=FREE_ALL)`): every member is freed and the rule's decisions for them are
deleted. The rule engine reads that as "never seen", groups the same findings again and stages a new creation. Every
evaluation of the rule opens a new group, a new outbox row and five new calls to the failing tracker, for as long as
the tracker keeps failing.

N2 (single): `deliver_creation` dead-letters without `note_skipped`, so the decision stays `staged` for good. A
`staged` decision is not touched by `reset_decisions` (it deletes only `would_create` and `skipped`) and the engine
never stages it again: the finding has no issue, no pending obligation, and no way back short of an operator
requeueing the outbox row (service level only).

N3 (move): `_move_open_members` (K60, the reopened members of a closed group move to the newer open group) stages
the announcing comment only when the target's link is `linked`. The engine's own join path hands a `creating` link to
`comment_target` which says `wait`; a move into a group whose issue is being created stages nothing, and the member
(`announced_at` NULL) is never announced.
"""
import os
import sys
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg12_support import naive_utc_now
from tests.test_intg_12_group_lifecycle import LifecycleCase


class CreationFailureTest(LifecycleCase):

    def deliver_at(self, hours):
        """One delivery pass `hours` from now: the backoff of a failed attempt (30 s .. 2 h) has passed."""
        from services.issue_delivery_service import Pacer, deliver_issue_obligations
        from tests.test_intg_02_outbox_delivery import FakeClock
        clock = FakeClock()
        tracker = self.tracker
        return deliver_issue_obligations(
            self.app, pacer=Pacer(clock=clock, sleep=clock.sleep), clock=clock, owner='later', recover=False,
            now=naive_utc_now() + timedelta(hours=hours),
            get_tracker=lambda tracker_type, connection_id=None: tracker)

    def until_dead(self, start):
        for step in range(1, 9):
            self.deliver_at(start + step * 3)

    def test_a_group_creation_that_dead_lettered_is_not_staged_again_by_the_next_evaluation(self):
        self.tracker.results['create_issue'] = (False, 'boom')
        self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-1111')
        self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-2222')
        self.make_rule(grouping='component_version')
        self.run_rules()
        self.until_dead(0)
        self.assertEqual([row.status for row in self.group_creations()], ['dead_letter'])
        self.run_rules()
        self.until_dead(100)
        self.assertEqual(len(self.group_creations()), 1,
                         'the next evaluation grouped the same findings again and staged a new creation')

    def test_a_single_creation_that_dead_lettered_leaves_no_staged_decision(self):
        self.tracker.results['create_issue'] = (False, 'boom')
        self.make_finding('x', severity='High')
        self.make_rule(grouping='none')
        self.run_rules()
        self.until_dead(0)
        self.assertEqual([row.status for row in self.creations()], ['dead_letter'])
        self.assertEqual([d for d in self.decisions() if d[1] == 'staged'], [],
                         'the decision says an issue is on its way; nothing is, and reset cannot clear it')

    def test_a_reopened_member_moved_into_a_group_whose_issue_is_being_created_is_owed_a_comment(self):
        from models.dashboard import LINK_CREATING
        _group1, (first, second) = self.group_with_issue()
        self.change(first)
        self.change(second)
        self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-3333')
        self.run_rules()
        newer = [g for g in self.groups() if g.state == 'open'][0].id
        self.deliver()
        link = self.group_link(newer)
        link.link_state = LINK_CREATING
        self.db.session.commit()
        self.reopen(first)
        self.assertIn(first, self.members(newer), 'the reopened finding moved to the newer group')
        self.assertEqual(len(self.comment_rows()), 1,
                         'the moved member is never announced: no comment is owed once the issue exists')


if __name__ == '__main__':
    unittest.main()
