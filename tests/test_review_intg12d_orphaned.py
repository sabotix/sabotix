"""Review of INTG-12 part D (branch review/intg12d): a group whose issue was orphaned.

Part D leaves a group with an orphaned issue `open` when its members are all closed or gone (departure 3 of the
plan's progress note). The group stays the open group of its component and version (`uq_issue_group_open_key`), so
the next finding of that component joins it: the engine adds the member, the announcing comment is skipped (the link
is orphaned) and no issue is ever created for the finding. The tests state what the next finding should get.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.test_intg_12_group_lifecycle import LifecycleCase


class OrphanedGroupTest(LifecycleCase):

    def orphan(self, group_id):
        from models.dashboard import LINK_ORPHANED, IssueLink
        self.db.session.query(IssueLink).filter_by(group_id=group_id).update(
            {'link_state': LINK_ORPHANED, 'last_error_class': 'issue_missing'})
        self.db.session.commit()

    def test_r12d_03_a_finding_after_an_orphaned_and_fully_closed_group_is_not_swallowed(self):
        group_id, (first, second) = self.group_with_issue()
        self.orphan(group_id)
        self.change(first)
        self.change(second)
        late = self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-9999')
        self.run_rules()
        self.deliver()
        self.assertNotIn(late, self.members(group_id),
                         'the finding joined a group whose issue is gone and whose members are all closed')
        creates = self.calls('create_issue')
        self.assertEqual(len(creates), 2, 'the new finding was given no issue')

    def test_r12d_03b_a_group_emptied_by_deletion_with_an_orphaned_issue_closes(self):
        from services.finding_deletion_service import delete_findings_in_scope
        group_id, findings = self.group_with_issue()
        self.orphan(group_id)
        delete_findings_in_scope(self.db.session, list(findings))
        self.db.session.commit()
        self.deliver()
        self.assertEqual(self.group_row(group_id).state, 'closed',
                         'an open group of no findings keeps the open slot of its component and version')


if __name__ == '__main__':
    unittest.main()
