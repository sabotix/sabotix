"""INTG-12 part C review fixes, beyond the reviewer's own tests (`test_review_intg12c_groups.py`, `..._body.py`).

- R12C-01: a group whose creation settles without an issue is closed and lets its findings go; the rules close an open
  group that has neither an issue nor a creation owed; a finding never joins a group closed meanwhile; part D does not
  move reopened members into such a group. Part D's open question: a member of a group whose issue was never created
  gets an issue when it reopens.
- R12C-03: a single-finding recovery does not adopt an issue for a finding that is a group member now.
- R12C-04: a grouped twin with nothing open to move retires the finding as usual.
- R12C-09: a recovery links an issue only when the marker is the last line of its description, in every tracker's
  shape, for a finding's claim and a group's.
- R12C-10: the dashboard's own addresses stay whole while the names lose `www.` and `@`.

The tracker is the recording fake of the INTG-12 tests; nothing leaves the process.
"""
import os
import sys
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg05_support import PROJECT
from tests.intg12_support import RuleCase, naive_utc_now
from tests.test_intg_12_group_lifecycle import LifecycleCase


def _searchable(results):
    class Searchable:
        SUPPORTS_MARKER_LOOKUP = True

        def find_issues_by_marker(self, project_ref, marker, created_after=None):
            return True, list(results)
    return Searchable()


def _found(description, number='88'):
    """A GitLab-shaped lookup result: the issue document is `raw`."""
    return {'number': number, 'url': f'https://gitlab.example/{PROJECT}/-/issues/{number}', 'issue_id': f'9{number}',
            'raw': {'iid': int(number), 'description': description}}


class GroupWithoutIssueTest(RuleCase):

    def set_finding(self, finding_id, **values):
        from models.native import NativeFinding
        row = self.db.session.get(NativeFinding, finding_id)
        for name, value in values.items():
            setattr(row, name, value)
        self.db.session.commit()

    def test_a_member_of_a_group_whose_issue_never_opened_gets_an_issue_when_it_reopens(self):
        first = self.sca_finding(cve='CVE-2021-1001')
        rule_id = self.make_rule(grouping='component_version')
        self.run_rules()
        (group,) = self.groups()
        self.set_finding(first, active=False, false_p=True)
        self.deliver()
        self.assertEqual(self.tracker.created, 0)
        (group,) = self.groups()
        self.assertEqual((group.state, group.member_count, self.members(group.id)), ('closed', 0, []))
        self.assertEqual(self.decided_findings(rule_id), [])
        (closed,) = self.audits('issue_group_closed')
        self.assertEqual((closed.target_type, closed.target_id), ('issue_group', str(group.id)))
        self.assertIn('without an issue', closed.detail)

        self.set_finding(first, active=True, false_p=False)
        self.run_rules()
        self.deliver()
        self.assertEqual(self.tracker.created, 1)
        newer = [g for g in self.groups() if g.state == 'open']
        self.assertEqual([self.members(g.id) for g in newer], [[first]])

    def test_a_group_the_binding_no_longer_takes_lets_its_finding_go_with_a_skipped_decision(self):
        from services import issue_creation_service as creation
        from services import issue_rule_service
        finding = self.sca_finding(cve='CVE-2021-1001')
        rule_id = self.make_rule(grouping='component_version')
        self.run_rules()
        binding = self.binding()
        binding.enabled = False
        self.db.session.commit()
        counts = self.deliver()
        # Part A review F2: settled without a request, its decision says why; no dead letter.
        self.assertEqual((counts['refused'], counts['skipped']), (0, 1))
        self.assertEqual(self.tracker.created, 0)
        (group,) = self.groups()
        self.assertEqual((group.state, self.members(group.id)), ('closed', []))
        # The decision is the terminal `skipped` (part A F4): the target that refused is not asked again at every run,
        # and "Evaluate again" clears it.
        self.assertEqual(self.decisions(rule_id), [(finding, 'skipped', 'binding_disabled')])
        binding = self.binding()
        binding.enabled = True
        self.db.session.commit()
        self.run_rules()
        self.assertEqual(len(self.groups()), 1)
        # It is free: no group covers it, and a person can open its issue.
        self.assertNotEqual(issue_rule_service.blocker_of(self.db.session, finding), 'covered_by_group')
        outcome = creation.create_issue_for_finding(finding, PROJECT, 'gitlab', tracker=self.tracker)
        self.assertEqual(outcome.status, creation.CREATED)

    def test_the_rules_close_an_open_group_without_an_issue_or_a_creation_owed(self):
        from models.native import NativeFinding
        from services import issue_group_service as groups
        stranded = self.sca_finding(cve='CVE-2021-1001')
        identity = groups.group_identity(self.db.session.get(NativeFinding, stranded))
        old, _created = groups.create_group(self.db.session, rule_id=None, project_id=self.project_id,
                                            identity=identity)
        groups.add_member(self.db.session, old.id, stranded)
        self.db.session.commit()
        self.assertFalse(groups.issue_owed_or_present(self.db.session, old.id))

        later = self.sca_finding(cve='CVE-2021-1002')
        self.make_rule(grouping='component_version')
        self.run_rules()
        by_id = {g.id: g for g in self.groups()}
        self.assertEqual(by_id[old.id].state, 'closed')
        self.assertEqual(self.members(old.id), [])
        (newer,) = [g for g in by_id.values() if g.state == 'open']
        self.assertEqual(self.members(newer.id), [later])
        self.run_rules()            # the stranded finding is a candidate again and joins the new group
        self.assertEqual(self.members(newer.id), sorted([stranded, later]))
        self.deliver()
        self.assertEqual(self.tracker.created, 1)

    def test_a_finding_does_not_join_a_group_closed_meanwhile(self):
        from models.native import NativeFinding, NativeIssueGroup, NativeIssueRule
        from services import issue_group_service as groups
        from services import issue_rule_service as rules
        finding = self.sca_finding(cve='CVE-2021-1001')
        identity = groups.group_identity(self.db.session.get(NativeFinding, finding))
        closed, _created = groups.create_group(self.db.session, rule_id=None, project_id=self.project_id,
                                               identity=identity)
        self.db.session.flush()
        self.db.session.execute(self.db.update(NativeIssueGroup).where(NativeIssueGroup.id == closed.id)
                                .values(state='closed'))
        self.db.session.commit()
        rule = self.db.session.get(NativeIssueRule, self.make_rule(grouping='component_version'))
        summary = {'mode': 'live', 'matched': 0, 'would_create': 0, 'staged': 0, 'skipped': {}, 'deferred': {}}
        run = rules._GroupRun(self.db.session, rule, rules.RunState(), summary, live=True, now=naive_utc_now(),
                              dashboard_url='')
        run.keys[(self.project_id, identity.key)] = closed.id      # what an earlier finding of this run had seen
        destination = rules.Destination(self.project_id, 'gitlab', PROJECT, self.connection.id)
        self.assertIsNone(run.join(finding, self.project_id, identity, destination))
        self.assertNotIn((self.project_id, identity.key), run.keys)
        self.db.session.rollback()
        self.assertEqual(self.members(closed.id), [])


class GroupDeliveryGateTest(RuleCase):
    """Part A's review F1 for a group's creation (a group is always rule work): the rule's own gate settles the group
    without a tracker call, and a member a person excluded, or one with a risk acceptance request waiting, is taken out
    of the group before its issue is created."""

    def test_a_group_whose_rule_was_disabled_is_settled_without_a_tracker_call(self):
        from models.native import NativeIssueRule
        first = self.sca_finding(cve='CVE-2021-1001')
        rule_id = self.make_rule(grouping='component_version')
        self.run_rules()
        self.db.session.get(NativeIssueRule, rule_id).enabled = False
        self.db.session.commit()
        counts = self.deliver()
        self.assertEqual((counts['skipped'], self.tracker.created, self.tracker.calls), (1, 0, []))
        (group,) = self.groups()
        self.assertEqual((group.state, self.members(group.id)), ('closed', []))
        self.assertEqual(self.decisions(rule_id), [(first, 'skipped', 'rule_disabled')])

    def test_the_switch_off_settles_a_group_without_a_tracker_call(self):
        first = self.sca_finding(cve='CVE-2021-1001')
        rule_id = self.make_rule(grouping='component_version')
        self.run_rules()
        self.settings.set('ISSUE_RULES_ENABLED', 'false')
        self.deliver()
        self.assertEqual(self.tracker.created, 0)
        self.assertEqual(self.decisions(rule_id), [(first, 'skipped', 'switched_off')])
        self.assertEqual(self.groups()[0].state, 'closed')

    def test_an_excluded_member_is_taken_out_before_the_issue_is_created(self):
        from models.native import NativeIssueRuleExclusion
        kept = self.sca_finding(cve='CVE-2021-1001')
        excluded = self.sca_finding(cve='CVE-2021-1002')
        rule_id = self.make_rule(grouping='component_version')
        self.run_rules()
        (group,) = self.groups()
        self.assertEqual(self.members(group.id), sorted([kept, excluded]))
        self.db.session.add(NativeIssueRuleExclusion(finding_id=excluded))
        self.db.session.commit()
        self.deliver()
        self.assertEqual(self.tracker.created, 1)
        self.assertEqual(self.members(group.id), [kept])
        self.assertEqual(self.groups()[0].member_count, 1)
        (call,) = [c for c in self.tracker.calls if c[0] == 'create_issue']
        self.assertNotIn(f'/finding/{excluded}', str(call))
        self.assertIn((excluded, 'skipped', 'person_excluded'), self.decisions(rule_id))
        (released,) = self.audits('issue_group_members_released')
        self.assertEqual(released.target_id, str(group.id))

    def test_a_group_whose_only_member_is_excluded_opens_no_issue_and_closes(self):
        from models.native import NativeIssueRuleExclusion
        only = self.sca_finding(cve='CVE-2021-1001')
        rule_id = self.make_rule(grouping='component_version')
        self.run_rules()
        self.db.session.add(NativeIssueRuleExclusion(finding_id=only))
        self.db.session.commit()
        self.deliver()
        self.assertEqual(self.tracker.created, 0)
        self.assertEqual(self.groups()[0].state, 'closed')
        self.assertEqual(self.decisions(rule_id), [(only, 'skipped', 'person_excluded')])


class FallbackIdentifierTest(unittest.TestCase):

    def test_a_finding_without_cve_or_ghsa_is_named_without_a_hash(self):
        """`Finding #41` would be issue #41 of the same project on GitLab and GitHub (a link, and a "mentioned in" note
        there)."""
        from services.issue_group_service import _GroupView, _identifier, group_body, MemberLine
        self.assertEqual(_identifier(41, None, None, None), 'Finding 41')
        line = MemberLine(41, _identifier(41, None, None, None), 'High', 'prod', 'Trivy', None, None)
        markdown = group_body(_GroupView(5, 7, 'lib', '1.0'), [line], 'https://dash.example').to_markdown()
        self.assertIn('Finding 41 (High', markdown)
        self.assertNotIn('#41', markdown)


class MoveIntoGroupWithoutIssueTest(LifecycleCase):

    def test_a_reopened_member_does_not_move_into_a_newer_group_without_an_issue(self):
        from models.native import NativeFinding
        from services import issue_group_service as groups
        group_id, (first, second) = self.group_with_issue()
        self.change(first)
        self.change(second)
        self.assertEqual(self.group_row(group_id).state, 'closed')
        # A newer open group of the same component with neither an issue nor a creation owed.
        stray = self.sca_finding(cve='CVE-2021-1999')
        identity = groups.group_identity(self.db.session.get(NativeFinding, stray))
        newer, created = groups.create_group(self.db.session, rule_id=None, project_id=self.project_id,
                                             identity=identity)
        self.assertTrue(created)
        groups.add_member(self.db.session, newer.id, stray)
        self.db.session.commit()

        self.reopen(first)
        self.assertEqual(self.group_row(newer.id).state, 'closed')
        self.assertEqual(self.members(newer.id), [])
        self.assertEqual(self.group_row(group_id).state, 'open')
        self.assertIn(first, self.members(group_id))


class SingleRecoveryTest(RuleCase):

    def stale_claim(self, **values):
        from models.dashboard import IssueLink
        from services import issue_creation_service as creation
        link = IssueLink(tracker_type='gitlab', tracker_project_ref=PROJECT, link_state='creating', status='opened',
                         created_at=naive_utc_now() - creation.CLAIM_TIMEOUT - timedelta(minutes=1), **values)
        self.db.session.add(link)
        self.db.session.commit()
        return link

    def test_a_finding_claim_is_not_recovered_onto_an_issue_that_names_its_marker_elsewhere(self):
        from services import issue_creation_service as creation
        finding = self.make_finding('single')
        marker = creation.finding_marker(finding)
        forged = _found(f"Scanner text: see {marker} for details\n\n<!-- secops-finding:999999 -->")
        claim = self.stale_claim(finding_id=finding)
        self.assertEqual(creation.recover_claim(claim, tracker=_searchable([forged])), creation.CLAIM_RELEASED)
        self.assertIsNone(self.link_of(finding))

    def test_a_finding_claim_is_recovered_onto_the_issue_that_ends_with_its_marker(self):
        from services import issue_creation_service as creation
        finding = self.make_finding('single')
        marker = creation.finding_marker(finding)
        forged = _found(f"see {marker}\n\n<!-- secops-finding:999999 -->", number='88')
        real = _found(f"body\n\n<!-- {marker} -->", number='89')
        claim = self.stale_claim(finding_id=finding)
        self.assertEqual(creation.recover_claim(claim, tracker=_searchable([forged, real])), creation.CLAIM_RECOVERED)
        self.assertEqual(self.link_of(finding).issue_number, '89')

    def test_a_group_claim_reads_the_description_of_each_trackers_answer(self):
        from models.dashboard import IssueLink
        from services import issue_creation_service as creation
        from services import issue_group_service as groups
        self.sca_finding(cve='CVE-2021-1001')
        self.make_rule(grouping='component_version')
        self.run_rules()
        (group,) = self.groups()
        marker = groups.group_marker(group.id)
        other = groups.group_marker(group.id + 1)
        shapes = {
            'github': {'raw': {'body': f'{marker} named\n\n<!-- {other} -->'}},
            'jira cloud': {'raw': {'fields': {'description': {'type': 'doc', 'version': 1, 'content': [
                {'type': 'paragraph', 'content': [{'type': 'text', 'text': f'{marker} named'}]},
                {'type': 'paragraph', 'content': [{'type': 'text', 'text': other}]}]}}}},
            'jira data center': {'raw': {'fields': {'description': f'{marker} named\n\n{{{{{other}}}}}'}}},
            'azure boards': {'raw': {'fields': {'System.Description':
                                                f'<p>{marker} named</p><p><code>{other}</code></p>'}}},
        }
        for shape, result in shapes.items():
            with self.subTest(shape):
                claim = self.stale_claim(group_id=group.id)
                found = dict(result, number='88', url='https://tracker.example/88', issue_id='988')
                self.assertEqual(creation.recover_claim(claim, tracker=_searchable([found])),
                                 creation.CLAIM_RELEASED)
                self.assertEqual(self.db.session.query(IssueLink).filter_by(group_id=group.id).count(), 0)


class MarkerIsLastTest(unittest.TestCase):

    def test_every_form_our_trackers_write_ends_with_its_marker(self):
        from services.issue_group_service import _GroupView, MemberLine, group_body
        from services.issue_tracker.base import BaseIssueTrackerService
        from services.issue_tracker.render import marker_is_last
        lines = [MemberLine(11, 'CVE-2021-44228', 'High', 'prod', 'Trivy', 'CVE-2021-44228', None)]
        body = group_body(_GroupView(5, 7, 'secops-group:5', '1.0'), lines, 'https://dash.example',
                          marker='secops-group:5')
        forms = {'markdown': BaseIssueTrackerService.embed_marker(body.to_markdown(), 'secops-group:5'),
                 'adf': body.to_adf(), 'html': body.to_html(), 'wiki': body.to_wiki()}
        for form, description in forms.items():
            with self.subTest(form):
                self.assertTrue(marker_is_last(description, 'secops-group:5'))
                self.assertFalse(marker_is_last(description, 'secops-group:50'))
                self.assertFalse(marker_is_last(description, 'secops-group:'))

    def test_a_marker_elsewhere_or_with_more_on_its_line_does_not_count(self):
        from services.issue_tracker.render import marker_is_last
        for description in ('secops-finding:41 and more', 'secops-finding:410', 'a\n\nsecops-finding:41\n\nlast words',
                            '', None):
            with self.subTest(description):
                self.assertFalse(marker_is_last(description, 'secops-finding:41'))
        self.assertTrue(marker_is_last('body\r\n\r\n<!-- secops-finding:41 -->\r\n', 'secops-finding:41'))


class TwinWithoutOpenLinkTest(RuleCase):

    def test_a_grouped_twin_with_nothing_open_to_move_retires_the_finding_as_usual(self):
        from models.dashboard import IssueLink
        from models.native import NativeFinding
        from services import issue_group_service as groups
        from services.scan_stream_service import _twin_decision, _twin_key
        old = self.make_finding('old stream', component='log4j-core', version='2.14.1', cve='CVE-2021-44228')
        twin = self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-44228')
        identity = groups.group_identity(self.db.session.get(NativeFinding, twin))
        group, _created = groups.create_group(self.db.session, rule_id=None, project_id=self.project_id,
                                              identity=identity)
        groups.add_member(self.db.session, group.id, twin)
        self.db.session.commit()
        finding = self.db.session.get(NativeFinding, old)
        key = _twin_key(finding.cve, finding.resolved_cve, finding.component_name)
        self.assertEqual(_twin_decision(self.db.session, finding, {key: [twin]}, IssueLink), {'kind': 'none'})
        self.link(old)
        decision = _twin_decision(self.db.session, finding, {key: [twin]}, IssueLink)
        self.assertEqual(decision['kind'], 'held')
        self.assertIn('issue group', decision['why'])


class DashboardAddressTest(unittest.TestCase):

    def test_the_dashboards_addresses_stay_whole_while_names_lose_www_and_at(self):
        from services.issue_group_service import _GroupView, MemberLine, _plain, group_body, member_comment
        dashboard = 'https://www.dash.example'
        hostile = 'www.evil.example a@b.example @all'
        line = MemberLine(11, 'CVE-2021-44228', 'High', _plain(hostile, 80), _plain('Trivy', 80), 'CVE-2021-44228',
                          None)
        markdown = group_body(_GroupView(5, 7, hostile, '1.0'), [line], dashboard).to_markdown()
        self.assertIn('https://www.dash.example/finding/11', markdown)
        self.assertIn('https://www.dash.example/project/7', markdown)
        self.assertIn('www .evil.example a(at)b.example (at)all', markdown)
        comment = member_comment(line, dashboard)
        self.assertIn('https://www.dash.example/finding/11', comment)
        self.assertNotIn('@', comment)


if __name__ == '__main__':
    unittest.main()
