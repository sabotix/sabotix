"""INTG-12 part D: where an SCA group's issue is shown (plan §3.8; K8 a).

The readers that joined `issue_link` on `finding_id` did not see a group's row. Served now: the finding page's card for a
member (which issue, how many findings it covers, what the tracker last said, "Check now" for the people who may use it,
no "Create issue"), the workbench's chip and `issue=` filter in the one query they already spent, the Project page's
Linked Issues and `/reports/issues` (one row per group issue, scoped like the findings'), the issue binding's linked
count, and "Check now" reading the group's row. Reading never writes a finding (K8 a).
"""
import os
import re
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg02c_support import GITLAB_URL, PROJECT  # noqa: E402
from tests.test_intg_09_readback_ui import _UiCase  # noqa: E402
from tests import sql_counter


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _GroupRows(_UiCase):

    def grouped(self, count=2, *, component='log4j-core', version='2.14.1', number='55', status='opened',
                tracker_state=None, link_state='linked', link=True, severity='High', **finding):
        """`count` findings of one component and version in a group, with the group's issue row (`link`): (group id,
        [finding ids])."""
        from models.dashboard import IssueLink
        from models.native import NativeFinding, NativeIssueGroup, NativeIssueGroupMember
        from services.issue_group_service import group_key
        ids = [self.finding(f'{component} vulnerability {index}', **finding) for index in range(count)]
        self.db.session.query(NativeFinding).filter(NativeFinding.id.in_(ids)).update(
            {'severity': severity}, synchronize_session=False)
        group = NativeIssueGroup(project_id=self.project_id, group_key=group_key(component, version),
                                 component_name=component, component_version=version, member_count=count,
                                 state='open' if status == 'opened' else 'closed')
        self.db.session.add(group)
        self.db.session.flush()
        for finding_id in ids:
            self.db.session.add(NativeIssueGroupMember(group_id=group.id, finding_id=finding_id))
        if link:
            self.db.session.add(IssueLink(
                group_id=group.id, tracker_type='gitlab', issue_number=number, tracker_project_ref=PROJECT,
                issue_url=f'{GITLAB_URL}/{PROJECT}/-/issues/{number}', status=status, link_state=link_state,
                connection_id=self.connection.id, tracker_state=tracker_state, tracker_state_source='poll',
                tracker_state_at=_now() if tracker_state else None,
                last_error_class='issue_missing' if link_state == 'orphaned' else None))
            self.gitlab.issues[(PROJECT, number)] = tracker_state or status
        self.db.session.commit()
        return group.id, ids

    def card(self, html):
        match = re.search(r'<div id="issue-group-card"[^>]*>.*?<!-- /issue-group-card -->', html, re.S)
        return match.group(0) if match else None


class FindingCardTest(_GroupRows):

    def test_a_member_page_names_the_groups_issue_and_offers_no_issue_of_its_own(self):
        group_id, (first, _second) = self.grouped()
        html = self.finding_page(first)
        card = self.card(html)
        self.assertIsNotNone(card)
        self.assertIn(f'data-issue-group="{group_id}"', card)
        self.assertIn('Issue #55', card)
        self.assertIn(f'{GITLAB_URL}/{PROJECT}/-/issues/55', card)
        self.assertIn('Covers 2 findings of log4j-core 2.14.1 (2 open).', card)
        self.assertNotIn('#createIssueModal', html, 'K55 a: the group tracks this finding')
        self.assertIsNone(self.band(html), 'the finding has no issue of its own')

    def test_the_open_count_follows_the_members(self):
        group_id, (first, second) = self.grouped()
        from models.native import NativeFinding
        row = self.db.session.get(NativeFinding, second)
        row.active, row.false_p = False, True
        self.db.session.commit()
        self.assertIn('Covers 2 findings of log4j-core 2.14.1 (1 open).', self.card(self.finding_page(first)))

    def test_a_finding_in_no_group_has_no_card(self):
        self.grouped()
        lone = self.finding('not grouped')
        self.assertIsNone(self.card(self.finding_page(lone)))

    def test_closed_on_the_tracker_by_hand_is_shown_with_the_open_count_and_changes_no_finding(self):
        from models.native import NativeFinding
        group_id, (first, second) = self.grouped(tracker_state='closed')
        card = self.card(self.finding_page(first))
        self.assertIn('data-group-drift="closed"', card)
        self.assertIn('Closed in GitLab by hand — 2 findings of this issue are still open here.', card)
        self.assertIn('The findings do not change because of this', card)
        self.db.session.expire_all()
        for finding_id in (first, second):
            self.assertTrue(self.db.session.get(NativeFinding, finding_id).active)

    def test_reopened_on_the_tracker_by_hand_is_shown(self):
        group_id, (first, _second) = self.grouped(status='closed', tracker_state='opened', active=False,
                                                  mitigated=True)
        card = self.card(self.finding_page(first))
        self.assertIn('data-group-drift="opened"', card)
        self.assertIn('Reopened in GitLab by hand — the findings of this issue are closed here.', card)

    def test_a_gone_issue_and_an_issue_not_created_yet(self):
        _gone, (first, _s) = self.grouped(link_state='orphaned', tracker_state='opened', component='gone-lib')
        self.assertIn('The issue of this component and version is gone from the tracker',
                      self.card(self.finding_page(first)))
        _g, (waiting, _w) = self.grouped(link=False, component='waiting-lib')
        self.assertIn('The issue of this component and version is not created yet.',
                      self.card(self.finding_page(waiting)))

    def test_creating_is_said(self):
        _g, (first, _s) = self.grouped(link_state='creating', component='creating-lib')
        self.assertIn('is being created', self.card(self.finding_page(first)))

    def test_the_component_name_is_escaped(self):
        _g, (first, _s) = self.grouped(component='<img src=x onerror=alert(1)>')
        html = self.finding_page(first)
        self.assertNotIn('<img src=x onerror', self.card(html))
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', self.card(html))

    def test_check_now_is_for_the_people_who_may_use_it(self):
        _g, (first, _s) = self.grouped(tracker_state='closed')
        for user_id, shown in ((None, True), ('intg09b-secadmin', True), ('intg09c-owner', True),
                               ('intg09c-devgrant', False), ('intg09c-viewer', False)):
            with self.subTest(user=user_id):
                card = self.card(self.finding_page(first, user_id))
                self.assertEqual('data-tracker-check-now' in card, shown)

    def test_check_now_on_a_member_reads_the_groups_issue_and_changes_no_finding(self):
        from models.dashboard import IssueLink
        from models.native import NativeFinding
        group_id, (first, second) = self.grouped(tracker_state='opened')
        self.gitlab.issues[(PROJECT, '55')] = 'closed'
        response = self.check_now(first)
        self.assertIn(response.status_code, (302, 303))
        self.assertEqual(len(self.issue_reads()), 1)
        self.db.session.expire_all()
        link = self.db.session.query(IssueLink).filter_by(group_id=group_id).one()
        self.assertEqual((link.tracker_state, link.tracker_state_source, link.status), ('closed', 'manual', 'opened'))
        self.assertTrue(self.db.session.get(NativeFinding, first).active)
        from models import AuditLog
        (entry,) = self.db.session.query(AuditLog).filter_by(action='issue_link_read').all()
        self.assertEqual((entry.target_type, entry.target_id), ('finding', str(first)))


class ListReaderTest(_GroupRows):

    def test_the_workbench_chip_shows_the_groups_issue_for_a_member(self):
        group_id, (first, second) = self.grouped(tracker_state='closed')
        lone = self.finding('not grouped')
        for path in ('/findings', '/triage', '/my-queue'):
            with self.subTest(path=path):
                html = self.client_as('intg09c-owner').get(path).get_data(as_text=True)
                self.assertGreaterEqual(html.count('#55 · closed by hand'), 2, 'a chip for each member')
                self.assertEqual(html.count('data-tracker-health="drift"') % 2, 0)

    def test_links_by_finding_is_one_query_for_own_group_and_no_link(self):
        from services.issue_group_reader_service import links_by_finding
        group_id, (first, second) = self.grouped()
        own = self.finding('own issue')
        self.link(own, number='7')
        none = self.finding('no issue')
        with sql_counter.statements(self.db.engine) as statements:
            found = links_by_finding(self.db.session, [first, second, own, none])
        self.assertEqual(len(statements), 1)
        self.assertEqual(sorted(found), sorted([first, second, own]))
        self.assertEqual({found[first].group_id, found[second].group_id}, {group_id})
        self.assertEqual(found[own].finding_id, own)
        self.assertEqual(links_by_finding(self.db.session, []), {})

    def test_the_issue_filter_counts_a_member_as_linked(self):
        from services.findings_service import FindingsService

        def listed(**filters):
            rows, total = FindingsService(self.db.session).get_all_findings(
                page=1, per_page=100, return_total=True, product_id=self.project_id, active_only=True, **filters)
            return {row['id'] for row in rows}

        group_id, (first, second) = self.grouped(component='a-lib', tracker_state='closed')
        _g2, (calm, _c2) = self.grouped(component='b-lib', number='56', tracker_state='opened')
        lone = self.finding('not grouped')
        everyone = {first, second, calm, _c2, lone}
        self.assertEqual(listed(issue='linked'), everyone - {lone})
        self.assertEqual(listed(issue='none'), {lone})
        self.assertEqual(listed(issue='drift'), {first, second})

    def test_the_issue_binding_counts_a_groups_issue_as_a_linked_issue(self):
        from services.issue_binding_service import linked_issue_count
        self.grouped()
        self.assertEqual(linked_issue_count(self.project_id), 1)


class IssueRowsTest(_GroupRows):

    def test_the_project_page_lists_a_group_issue_as_one_row(self):
        group_id, (first, _second) = self.grouped(severity='Critical', tracker_state='closed')
        html = self.admin_client().get(f'/project/{self.project_id}').get_data(as_text=True)
        table = re.search(r'Linked Issues</div>.*?</table>', html, re.S).group(0)
        self.assertEqual(table.count(f'data-issue-group="{group_id}"'), 1)
        self.assertIn('log4j-core 2.14.1', table)
        self.assertIn('2 findings (2 open)', table)
        self.assertIn('#55', table)
        self.assertIn('Critical', table)
        self.assertIn('data-tracker-health="drift"', table)
        self.assertNotIn(f'/finding/{first}', table, 'the issue lists its findings; the row is the group')

    def test_the_project_page_narrows_a_group_to_the_environment_of_its_members(self):
        from models.native import NativeEnvironment
        group_id, _ids = self.grouped()
        other = NativeEnvironment(name='elsewhere', product_id=self.project_id)
        self.db.session.add(other)
        self.db.session.commit()
        html = self.admin_client().get(f'/project/{self.project_id}?environment_id={other.id}').get_data(as_text=True)
        self.assertNotIn(f'data-issue-group="{group_id}"', html)

    def test_the_report_lists_the_group_with_the_findings_and_counts_it(self):
        group_id, (first, _second) = self.grouped(severity='High', tracker_state='closed')
        single = self.finding('single issue')
        self.link(single, number='9')
        html = self.admin_client().get('/reports/issues').get_data(as_text=True)
        self.assertEqual(html.count(f'data-issue-group="{group_id}"'), 1)
        self.assertIn('2 findings (2 open)', html)
        self.assertIn('single issue', html)
        self.assertRegex(html, r'(?s)data-issue-tile="drift".*?Differ from tracker.*?fw-extra-bold text-dark">1<')

    def test_the_report_is_scoped_like_the_findings(self):
        group_id, _ids = self.grouped()
        granted = self.admin_client().get('/reports/issues').get_data(as_text=True)
        self.assertIn(f'data-issue-group="{group_id}"', granted)
        stranger = self.client_as('intg09c-viewer')       # a viewer of the Project sees it; nobody else does
        from models import User
        outsider = User(id='intg12d-outsider', name='Outsider', email='intg12d-outsider@example.com')
        outsider.role = 'developer'
        self.db.session.add(outsider)
        self.db.session.commit()
        hidden = self.client_as('intg12d-outsider').get('/reports/issues').get_data(as_text=True)
        self.assertNotIn(f'data-issue-group="{group_id}"', hidden)

    def test_group_issue_rows_scope_means_nothing_for_an_empty_list(self):
        from services.issue_group_reader_service import group_issue_rows
        group_id, _ids = self.grouped()
        self.assertEqual(group_issue_rows(self.db.session, scope=[]), [])
        self.assertEqual([row.group.id for row in group_issue_rows(self.db.session, scope=None)], [group_id])
        self.assertEqual([row.group.id for row in group_issue_rows(self.db.session, scope=[self.project_id])],
                         [group_id])
        self.assertEqual(group_issue_rows(self.db.session, scope=[self.project_id + 99]), [])

    def test_the_rows_severity_is_the_highest_of_the_open_members(self):
        from services.issue_group_reader_service import group_issue_rows
        from models.native import NativeFinding
        group_id, (first, second) = self.grouped(severity='Medium')
        self.db.session.get(NativeFinding, first).severity = 'Critical'
        self.db.session.commit()
        (row,) = group_issue_rows(self.db.session)
        self.assertEqual((row.severity, row.member_count, row.open_count), ('Critical', 2, 2))
        self.db.session.get(NativeFinding, first).active = False
        self.db.session.get(NativeFinding, first).false_p = True
        self.db.session.commit()
        (row,) = group_issue_rows(self.db.session)
        self.assertEqual((row.severity, row.open_count), ('Medium', 1))


if __name__ == '__main__':
    unittest.main()
