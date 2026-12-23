"""Review of INTG-12 part C (branch review/intg12c; part D makes them pass): readers and writers of `issue_link` that now meet a row whose
`finding_id` is NULL (a group's issue). 

Not covered here because the plan names them as part D (§3.8): the finding page card, `/reports/issues`, the project
page's issue list and the list-page icons all join on `finding_id` and do not show a group's issue.

- R12C-05: `issue_binding_service.linked_issue_count` ignores a Project's group issues.
- R12C-06: the workbench filter `issue=none` lists a member whose group issue is linked (and `issue=linked` omits it).
- R12C-07: the link health audit rows (orphaned, restored) of a group's issue name no group and no finding.
- R12C-08: the Audit Log's Project and Environment filters cannot reach a group's audit rows.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg12_support import RuleCase


class GroupIssueReadersTest(RuleCase):

    def open_group_with_issue(self):
        """A grouped rule, one member, the delivery run: (group, member finding id, the group's linked IssueLink)."""
        from models.dashboard import IssueLink
        member = self.sca_finding(cve='CVE-2021-1001')
        self.make_rule(grouping='component_version')
        self.run_rules()
        self.deliver()
        (group,) = self.groups()
        link = self.db.session.query(IssueLink).filter_by(group_id=group.id).one()
        self.assertEqual(link.link_state, 'linked')
        return group, member, link

    def test_the_bindings_count_of_linked_issues_includes_the_groups_issue(self):
        from services import issue_binding_service as bindings
        self.open_group_with_issue()
        self.assertEqual(bindings.linked_issue_count(self.project_id), 1,
                         "the binding form says 'the 0 issues already linked stay where they were opened'")

    def test_the_issue_filter_does_not_call_a_member_of_a_linked_group_issueless(self):
        from services.findings_service import FindingsService
        _group, member, _link = self.open_group_with_issue()
        service = FindingsService(self.db.session)

        def listed(**filters):
            rows, _total = service.get_all_findings(page=1, per_page=100, return_total=True,
                                                    product_id=self.project_id, active_only=True, **filters)
            return {row['id'] for row in rows}

        self.assertNotIn(member, listed(issue='none'),
                         "the list of findings without a tracker issue offers a finding the group's issue tracks")

    def test_the_orphaning_of_a_groups_issue_is_audited_against_the_group(self):
        from services import issue_link_health_service as health
        group, _member, link = self.open_group_with_issue()
        self.assertTrue(health.orphan_link(link.id, 'issue_missing', 'gone'))
        self.assertTrue(health.restore_link(link.id))
        for action in ('issue_link_orphaned', 'issue_link_restored'):
            with self.subTest(action):
                (entry,) = self.audits(action)
                self.assertEqual((entry.target_type, entry.target_id), ('issue_group', str(group.id)),
                                 f'{action} names target {entry.target_type}:{entry.target_id}')

    def test_the_audit_logs_project_filter_reaches_the_groups_audit_rows(self):
        from services.audit_log_service import build_audit_query
        group, _member, _link = self.open_group_with_issue()
        (created,) = self.audits('issue_create')
        self.assertEqual((created.target_type, created.target_id), ('issue_group', str(group.id)))
        for filters in ({'project': str(self.project_id)}, {'environment_id': self.environment_id}):
            with self.subTest(filters):
                ids = {row.id for row in build_audit_query(self.db.session, filters).all()}
                self.assertIn(created.id, ids, "the issue the rules opened for this Project cannot be found by Project")


if __name__ == '__main__':
    unittest.main()
