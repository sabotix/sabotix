"""Review of INTG-12 part D (branch review/intg12d): races in `issue_group_sync_service.sync_issue_group`.

Each scenario interleaves a second writer at the exact point where the first sync has read the members and is about to
change something. The tracker is the recording fake; nothing leaves the process.

R12D-01:  the group is flipped to `closed` by a conditional UPDATE that looks only at the group row, not at its
          members, so a member that joined (the rule engine) after the read is closed with the group.
R12D-01b: the same flip, with the member arriving by a K60 move instead of the rule engine.
R12D-02:  a reopen sync that runs between the first sync's group flip and its status claim finds the link still
          `opened`, does nothing, and the first sync then closes the issue of a group that has an open member.

`TwoSyncsAtOnceTest` is what holds (one comment, one audit row per change); it passes.
For each race, `test_..._the_sweep_finds_it` pinned on the reviewed commit what limited the damage: the 20-minute
sweep saw the difference. Since the fix (cloud/fix-intg12-reviews) there is no difference left to see, and the tests
state that instead (`test_..._leaves_nothing_for_the_sweep`).
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from unittest import mock

from tests.test_intg_12_group_lifecycle import LifecycleCase


class RaceCase(LifecycleCase):

    def join_after_the_read(self):
        """Both members closed, a third finding joins the still open group between the sync's read and its flip.
        Returns (group id, the late finding)."""
        from services import issue_group_sync_service as sync
        group_id, (first, second) = self.group_with_issue()
        self.change(first, deliver=False)
        self.change(second, deliver=False)
        late = self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-9999')
        original = sync._close_group_state
        joined = []

        def join_then_flip(*args, **kwargs):
            self.run_rules()                                  # the rule engine runs inside the window
            joined.extend(self.members(group_id))
            return original(*args, **kwargs)

        with mock.patch.object(sync, '_close_group_state', side_effect=join_then_flip):
            self.deliver()
        self.assertIn(late, joined, 'the late finding joined the still open group')
        return group_id, late

    def move_in_after_the_read(self):
        """The newer group wants its issue closed; a member of the older, closed group opens again and moves into it
        between the sync's read and its flip. Returns (newer group id, the moved finding)."""
        from services import issue_group_sync_service as sync
        old_id, (first, second) = self.group_with_issue()
        self.change(first)
        self.change(second)
        newer = self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-9999')
        self.run_rules()
        self.deliver()
        old, new = self.groups()
        self.change(newer, deliver=False)
        original = sync._close_group_state
        calls = []

        def move_then_flip(*args, **kwargs):
            self.reopen_finding(first)
            calls.append(sync.sync_issue_group(self.app, old.id, tracker_factory=lambda key: self.tracker))
            return original(*args, **kwargs)

        with mock.patch.object(sync, '_close_group_state', side_effect=move_then_flip):
            self.deliver()
        self.assertEqual(len(calls), 1)
        self.assertIn(first, self.members(new.id), 'the reopened member moved to the newer group')
        return new.id, first

    def reopen_inside_the_close_window(self):
        """A member opens again and a second worker syncs the group while the first is inside the tracker's close
        (its row is the one that member's change staged, so it is consumed there). Returns (group id, the member)."""
        from services import issue_group_sync_service as sync
        group_id, (first, second) = self.group_with_issue()
        self.change(first, deliver=False)
        self.change(second, deliver=False)
        seen = []

        def reopen_and_sync():
            self.tracker.on_close = None
            self.reopen_finding(second)
            seen.append(sync.sync_issue_group(self.app, group_id, tracker_factory=lambda key: self.tracker))

        self.tracker.on_close = reopen_and_sync
        self.deliver()
        self.assertEqual(len(seen), 1)
        return group_id, second

    def drifted(self):
        from services import issue_drift_service as drift
        self.db.session.expire_all()
        return drift.drifted_groups(self.db.session)


class CloseRaceTest(RaceCase):

    def test_r12d_01_a_member_that_joins_after_the_read_keeps_the_group_and_its_issue_open(self):
        group_id, _late = self.join_after_the_read()
        group, link = self.group_row(group_id), self.group_link(group_id)
        self.assertEqual(self.calls('close_issue'), [], 'the issue of a group with an open member was closed')
        self.assertEqual((group.state, link.status), ('open', 'opened'))
        self.assertEqual([c for c in self.tracker.comments() if 'Auto-closed' in c], [])

    def test_r12d_01_leaves_nothing_for_the_sweep(self):
        group_id, _late = self.join_after_the_read()
        self.assertEqual(self.drifted(), [])

    def test_r12d_01b_a_member_moved_in_after_the_read_keeps_the_newer_group_and_its_issue_open(self):
        new_id, _moved = self.move_in_after_the_read()
        group, link = self.group_row(new_id), self.group_link(new_id)
        self.assertEqual((group.state, link.status), ('open', 'opened'),
                         'the newer group was closed with an open member that moved into it')

    def test_r12d_01b_leaves_nothing_for_the_sweep(self):
        new_id, _moved = self.move_in_after_the_read()
        self.assertEqual(self.drifted(), [])


class CloseWindowTest(RaceCase):

    def test_r12d_02_a_reopen_inside_the_close_window_is_not_lost(self):
        group_id, second = self.reopen_inside_the_close_window()
        group, link = self.group_row(group_id), self.group_link(group_id)
        from models.native import NativeFinding
        self.assertTrue(self.db.session.get(NativeFinding, second).active)
        consistent = (group.state, link.status) == ('open', 'opened')
        owed = any(row.status in ('pending', 'failed', 'processing') for row in self.sync_rows())
        self.assertTrue(
            consistent or owed,
            f"group {group.state} / issue {link.status} with an open member and no sync owed: nothing brings the "
            f"issue back before the 20-minute sweep (rows: {[(r.status, r.event_type) for r in self.sync_rows()]})")

    def test_r12d_02_owes_the_reopen_to_the_delivery_not_the_sweep(self):
        """The sync that won the close claim stages the group's sync itself, so the sweep skips the group (a sync
        waits) and the next delivery run reopens the issue with one comment."""
        group_id, _second = self.reopen_inside_the_close_window()
        self.assertEqual(self.drifted(), [])
        self.deliver()
        group, link = self.group_row(group_id), self.group_link(group_id)
        self.assertEqual((group.state, link.status), ('open', 'opened'))
        self.assertEqual(len([c for c in self.tracker.comments() if 'Auto-reopened' in c]), 1)
        self.assertEqual([c for c in self.tracker.comments() if 'Auto-closed' in c], [],
                         'the close comment would say what is not true any more')


class TwoSyncsAtOnceTest(RaceCase):
    """What holds: two syncs of one group that overlap change the tracker's issue twice at most and comment once."""

    def test_two_overlapping_closes_post_one_comment_and_audit_once(self):
        from services import issue_group_sync_service as sync
        group_id, (first, second) = self.group_with_issue()
        self.change(first, deliver=False)
        self.change(second, deliver=False)
        results = []

        def second_worker():
            self.tracker.on_close = None
            results.append(sync.sync_issue_group(self.app, group_id, tracker_factory=lambda key: self.tracker))

        self.tracker.on_close = second_worker
        self.deliver()
        self.assertEqual(len(results), 1)
        self.assertEqual(len(self.calls('close_issue')), 2, 'closing is idempotent on the tracker')
        self.assertEqual(len([c for c in self.tracker.comments() if 'Auto-closed' in c]), 1)
        self.assertEqual(len(self.audits('issue_group_closed')), 1)
        self.assertEqual(len(self.audits('issue_auto_closed')), 1)
        self.assertEqual((self.group_row(group_id).state, self.group_link(group_id).status), ('closed', 'closed'))

    def test_two_overlapping_reopens_post_one_comment_and_audit_once(self):
        from services import issue_group_sync_service as sync
        group_id, (first, second) = self.group_with_issue()
        self.change(first)
        self.change(second)
        self.reopen_finding(second)
        from utils.async_sync import trigger_finding_sync
        trigger_finding_sync(second)
        results = []
        original = self.tracker.reopen_issue

        def reopen_twice(project_ref, issue_number):
            self.tracker.reopen_issue = original
            results.append(sync.sync_issue_group(self.app, group_id, tracker_factory=lambda key: self.tracker))
            return original(project_ref, issue_number)

        self.tracker.reopen_issue = reopen_twice
        self.deliver()
        self.assertEqual(len(results), 1)
        self.assertEqual(len(self.calls('reopen_issue')), 2)
        self.assertEqual(len([c for c in self.tracker.comments() if 'Auto-reopened' in c]), 1)
        self.assertEqual(len(self.audits('issue_group_reopened')), 1)
        self.assertEqual(len(self.audits('issue_auto_reopened')), 1)
        self.assertEqual((self.group_row(group_id).state, self.group_link(group_id).status), ('open', 'opened'))


if __name__ == '__main__':
    unittest.main()
