"""Review of INTG-12 part C (branch review/intg12c): what the group engine, the claim and the recovery do at their
edges. Every test here FAILS on the reviewed commit and passes once the finding it names is fixed.

- R12C-01: a group whose issue never opened keeps absorbing the component's next findings, which then never get an issue.
- R12C-02: a member that joined after a claim began is marked announced by that claim's recovery, so no tracker issue
  ever names it.
- R12C-03: a creation that outlives its released claim links its issue to a finding that joined a group meanwhile
  (K55 a: a group member gets no issue of its own).
- R12C-04: the cutover twin move gives a finding's issue link to a twin that is a group member (K55 a again).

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
from tests.intg12_support import LabelRecordingTracker, RuleCase, naive_utc_now


class GroupWithoutIssueTest(RuleCase):
    """R12C-01. Part D closes a group whose members are all inactive; nothing closes a group whose issue was never
    created, and the engine's candidate query and `join` both treat membership as 'tracked'."""

    def close(self, finding_id):
        from models.native import NativeFinding
        row = self.db.session.get(NativeFinding, finding_id)
        row.active = False
        row.false_p = True
        self.db.session.commit()

    def test_a_group_whose_issue_never_opened_does_not_swallow_the_next_finding(self):
        first = self.sca_finding(cve='CVE-2021-1001')
        self.make_rule(grouping='component_version')
        self.run_rules()
        (group,) = self.groups()
        # The first finding is fixed (or marked false positive) before the delivery gets to it: the group's creation is
        # settled as GROUP_CLOSED, delivered, and no issue exists.
        self.close(first)
        self.deliver()
        self.assertEqual(self.tracker.created, 0)

        later = self.sca_finding(cve='CVE-2021-1002')
        self.run_rules()
        self.deliver()
        self.assertEqual(
            self.tracker.created, 1,
            f'finding #{later} matched the rule, joined group #{group.id} (state {self.groups()[0].state}) that has '
            f'no issue and none owed, and was never given an issue')

    def test_a_group_whose_creation_was_refused_for_good_does_not_swallow_the_next_finding(self):
        from models.native import NativeIssueTrackerBinding
        self.sca_finding(cve='CVE-2021-1001')
        self.make_rule(grouping='component_version')
        self.run_rules()
        # The Project's binding is switched off while the creation waits. Adapted at the merge with part A's review
        # (F2): a rule's creation the binding no longer takes is settled without a request, its decisions `skipped`,
        # instead of the reviewed tree's `target_refused` dead letter, so it counts as skipped, not refused.
        binding = self.binding()
        binding.enabled = False
        self.db.session.commit()
        counts = self.deliver()
        self.assertEqual((counts['refused'], counts['skipped']), (0, 1))
        binding = self.db.session.get(NativeIssueTrackerBinding, binding.id)
        binding.enabled = True
        self.db.session.commit()

        later = self.sca_finding(cve='CVE-2021-1002')
        self.run_rules()
        self.deliver()
        self.assertEqual(self.tracker.created, 1, f'finding #{later} has neither an issue nor one owed')


class RecoveryAnnouncementTest(RuleCase):
    """R12C-02: `recover_group_claim` reads every member as announced ('the body is lost'), including the ones that
    joined after the claim began and so cannot be in the body the crashed creation built."""

    def test_a_member_added_after_the_claim_began_is_still_announced_after_the_recovery(self):
        from models.dashboard import IssueLink
        from services import issue_creation_service as creation
        self.sca_finding(cve='CVE-2021-1001')
        self.make_rule(grouping='component_version')
        self.run_rules()
        (group,) = self.groups()
        claim = IssueLink(group_id=group.id, tracker_type='gitlab', tracker_project_ref=PROJECT,
                          link_state='creating', status='opened',
                          created_at=naive_utc_now() - creation.CLAIM_TIMEOUT - timedelta(minutes=1))
        self.db.session.add(claim)
        self.db.session.commit()

        later = self.sca_finding(cve='CVE-2021-1002', severity='Critical')
        self.run_rules()
        self.assertEqual(self.members(group.id)[-1], later)

        class Searchable:
            SUPPORTS_MARKER_LOOKUP = True

            def find_issues_by_marker(self, project_ref, marker, created_after=None):
                return True, [{'number': '77', 'url': f'https://gitlab.example/{project_ref}/-/issues/77',
                               'issue_id': '977'}]

        self.assertEqual(creation.recover_claim(claim, tracker=Searchable()), creation.CLAIM_RECOVERED)
        self.deliver()
        announced = [text for text in self.tracker.comments() if f'/finding/{later}' in text]
        self.assertEqual(len(announced), 1,
                         f'finding #{later} joined group #{group.id} after the claim began; the recovered issue '
                         f'cannot list it, and no comment announced it')


class ReleasedClaimTest(RuleCase):
    """R12C-03: `issue_creation_service._adopt` inserts a finding's linked row with neither the finding's lock nor a
    look at its group."""

    def test_a_creation_that_outlives_its_claim_does_not_link_a_finding_that_joined_a_group_meanwhile(self):
        from models.dashboard import IssueLink
        from models.native import NativeFinding
        from services import issue_creation_service as creation
        from services import issue_group_service as groups
        finding = self.sca_finding(cve='CVE-2021-1001')
        case = self

        class RacedTracker(LabelRecordingTracker):
            def create_issue(self, *args, **kwargs):
                # While the tracker call runs, a recovery released the claim and the engine, finding the finding
                # free, put it into a group (the engine's own sequence: lock, free?, group, member).
                case.db.session.execute(case.db.delete(IssueLink).where(IssueLink.finding_id == finding))
                case.db.session.commit()
                assert groups.finding_is_free(case.db.session, finding)
                identity = groups.group_identity(case.db.session.get(NativeFinding, finding))
                group, _created = groups.create_group(case.db.session, rule_id=None, project_id=case.project_id,
                                                      identity=identity)
                groups.add_member(case.db.session, group.id, finding)
                case.db.session.commit()
                return super().create_issue(*args, **kwargs)

        outcome = creation.create_issue_for_finding(finding, PROJECT, 'gitlab', tracker=RacedTracker())
        self.assertIsNotNone(groups.group_of_finding(self.db.session, finding))
        self.assertIsNone(self.link_of(finding),
                          f'a finding in a group got an issue of its own (outcome {outcome.status})')


class TwinMoveTest(RuleCase):
    """R12C-04: the cutover rule (`scan_stream_service._twin_decision`) moves a finding's open issue link to its twin
    when the twin has none; a twin that is a group member is tracked by the group's issue."""

    def test_the_twin_move_does_not_give_a_group_member_an_issue_of_its_own(self):
        from models.dashboard import IssueLink
        from models.native import NativeFinding
        from services import issue_group_service as groups
        from services.scan_stream_service import _twin_decision, _twin_key
        old = self.make_finding('old stream', component='log4j-core', version='2.14.1', cve='CVE-2021-44228')
        self.link(old)
        twin = self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-44228')
        identity = groups.group_identity(self.db.session.get(NativeFinding, twin))
        group, _created = groups.create_group(self.db.session, rule_id=None, project_id=self.project_id,
                                              identity=identity)
        groups.add_member(self.db.session, group.id, twin)
        self.db.session.commit()

        finding = self.db.session.get(NativeFinding, old)
        key = _twin_key(finding.cve, finding.resolved_cve, finding.component_name)
        decision = _twin_decision(self.db.session, finding, {key: [twin]}, IssueLink)
        self.assertNotEqual(decision['kind'], 'twin',
                            'the issue link of the old finding would move onto a finding the group already tracks')


if __name__ == '__main__':
    unittest.main()
