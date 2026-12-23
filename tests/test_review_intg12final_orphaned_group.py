"""Review of INTG-12 as a whole (branch review/intg12final): a group whose issue was orphaned while it still has open
members.

Part D's review (R12D-03) fixed the group whose members are all closed. The other half of the same state is left:
the issue goes missing on the tracker while the group still covers open findings. The group stays `open` (it holds the
open slot of its component and version), its link is `orphaned`, and:

  - a finding's own orphaned link can be replaced by a person (the finding page offers a new issue), but a finding in
    a group has no issue of its own (K55 a) and the finding page offers no new issue for the group;
  - `create_issue_for_group` knows how to replace an orphaned row (`_replace_orphaned`), but only an
    `issue_group_create` obligation reaches it, and the engine stages one only when it opens a group;
  - the drift sweep restores an orphaned link only when the issue answers again, which a deleted issue never does.

So the group, and every finding that joins it later, is covered by an issue nobody writes to, for good. The tests state
what the state should offer: a path to an issue for the group's open findings.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.test_intg_12_group_lifecycle import LifecycleCase


class OrphanedGroupWithOpenMembersTest(LifecycleCase):

    def orphan(self, group_id):
        from models.dashboard import LINK_ORPHANED, IssueLink
        self.db.session.query(IssueLink).filter_by(group_id=group_id).update(
            {'link_state': LINK_ORPHANED, 'last_error_class': 'issue_missing'})
        self.db.session.commit()

    def sweep(self):
        """The 20-minute issue sync sweep's staging of the groups (`issue_sync_service.sync_issue_status` calls it)."""
        from services import issue_drift_service as drift
        return drift.stage_drifted_groups(self.db.session)

    def owed_group_creation(self, group_id):
        return [r for r in self.group_creations()
                if r.status in ('pending', 'failed', 'processing') and str(group_id) in str(r.aggregate_id)]

    def test_a_late_finding_of_a_group_with_an_orphaned_issue_gets_a_way_to_an_issue(self):
        group_id, (first, second) = self.group_with_issue()
        self.orphan(group_id)
        late = self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-9999')
        self.run_rules()
        self.deliver()
        self.sweep()
        self.deliver()
        self.run_rules()
        self.deliver()
        link = self.group_link(group_id)
        creates = self.calls('create_issue')
        joined = late in self.members(group_id)
        self.assertTrue(
            (not joined) or (not link.is_orphaned) or len(creates) >= 2 or self.owed_group_creation(group_id),
            f"the late finding joined group {group_id} whose issue is orphaned; no new issue was created "
            f"({len(creates)} creation call(s)) and none is owed (group rows: "
            f"{[(r.status, r.event_type) for r in self.group_creations()]})")

    def test_an_orphaned_group_issue_with_open_members_is_replaced_without_a_person(self):
        group_id, (first, second) = self.group_with_issue()
        self.orphan(group_id)
        self.run_rules()
        self.sweep()
        self.deliver()
        link = self.group_link(group_id)
        creates = self.calls('create_issue')
        self.assertTrue(
            not link.is_orphaned or len(creates) >= 2 or self.owed_group_creation(group_id),
            'the group has two open findings, an orphaned issue and nothing that creates another one')


if __name__ == '__main__':
    unittest.main()
