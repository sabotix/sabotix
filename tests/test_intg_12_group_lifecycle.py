"""INTG-12 part D: an SCA group's issue follows its members (plan §3.2; K8 a, K60 a).

Closed when every member is closed (one comment, the reason chosen from the members), left alone while one is open or
only deferred by a time-bound risk acceptance, reopened when a member is open again, a closed group takes no new
member and the next finding of its component opens a new group whose issue points back (K60), a closed group's member
that reopens while a newer group is open moves there instead of making a second open group, the staging from a
finding's change, from the lifecycle outbox and from the 20-minute sweep, a refused call and a refused comment, the
deletion of members, and K8 a (what a person did on the tracker never changes a finding). The tracker is a recording
fake; nothing leaves the process.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg05_support import PROJECT
from tests.intg12_support import LabelRecordingTracker, RuleCase, naive_utc_now


class ReasonTracker(LabelRecordingTracker):
    """GitHub-shaped: it takes the close reason."""

    capabilities = frozenset({'close_reason', 'reopen', 'labels'})

    def __init__(self, **results):
        super().__init__(**results)
        self.reasons = []

    def close_issue(self, project_ref, issue_number, reason=None):
        self.reasons.append(reason)
        return super().close_issue(project_ref, issue_number)


class LifecycleCase(RuleCase):

    def group_with_issue(self, count=2, *, component='log4j-core', version='2.14.1', **kwargs):
        """`count` findings of one component and version, grouped by a rule, their issue opened: (group id, [ids])."""
        findings = [self.sca_finding(component, version, cve=f'CVE-2021-{1000 + len(self.members_made) + i}', **kwargs)
                    for i in range(count)]
        self.members_made.extend(findings)
        if not getattr(self, 'rule_id', None):
            self.rule_id = self.make_rule(grouping='component_version')
        self.run_rules()
        self.deliver()
        group = [g for g in self.groups() if g.component_name.lower() == component and g.state == 'open'][-1]
        return group.id, findings

    def setUp(self):
        super().setUp()
        self.members_made = []
        self.rule_id = None

    # -- changing a finding -----------------------------------------------------------------------------------------

    def set_finding(self, finding_id, **values):
        from models.native import NativeFinding
        row = self.db.session.get(NativeFinding, finding_id)
        for name, value in values.items():
            setattr(row, name, value)
        self.db.session.commit()

    def close_finding(self, finding_id, how='mitigated'):
        if how == 'mitigated':
            self.set_finding(finding_id, active=False, mitigated=naive_utc_now())
        else:
            self.set_finding(finding_id, active=False, **{how: True})

    def reopen_finding(self, finding_id):
        self.set_finding(finding_id, active=True, mitigated=None, false_p=False, out_of_scope=False, duplicate=False,
                         risk_accepted=False)

    def change(self, finding_id, how='mitigated', *, deliver=True):
        """Close `finding_id` and trigger its sync (what the status change paths do); the delivery runs."""
        from utils.async_sync import trigger_finding_sync
        self.close_finding(finding_id, how)
        staged = trigger_finding_sync(finding_id)
        if deliver:
            self.deliver()
        return staged

    def reopen(self, finding_id, *, deliver=True):
        from utils.async_sync import trigger_finding_sync
        self.reopen_finding(finding_id)
        staged = trigger_finding_sync(finding_id)
        if deliver:
            self.deliver()
        return staged

    # -- reading ----------------------------------------------------------------------------------------------------

    def group_row(self, group_id):
        from models.native import NativeIssueGroup
        self.db.session.expire_all()
        return self.db.session.get(NativeIssueGroup, group_id)

    def group_link(self, group_id):
        from models.dashboard import IssueLink
        self.db.session.expire_all()
        return self.db.session.query(IssueLink).filter_by(group_id=group_id).one()

    def sync_rows(self):
        from services.issue_delivery_service import DESTINATION, EVENT_GROUP_SYNC
        return self.rows(destination=DESTINATION, event_type=EVENT_GROUP_SYNC)

    def calls(self, name):
        return [call for call in self.tracker.calls if call[0] == name]


class CloseAndReopenTest(LifecycleCase):

    def test_closing_every_member_closes_the_issue_once_with_one_comment(self):
        group_id, (first, second) = self.group_with_issue()
        self.assertEqual(self.group_link(group_id).status, 'opened')
        self.assertTrue(self.change(first))
        self.assertEqual((self.calls('close_issue'), self.group_row(group_id).state), ([], 'open'),
                         'one member is still open')
        self.assertTrue(self.change(second))
        (close,) = self.calls('close_issue')
        self.assertEqual(close[1:], (PROJECT, self.group_link(group_id).issue_number))
        (comment,) = self.tracker.comments()
        self.assertIn('Auto-closed', comment)
        self.assertIn('none of the 2 finding(s)', comment)
        link, group = self.group_link(group_id), self.group_row(group_id)
        self.assertEqual((link.status, group.state), ('closed', 'closed'))
        self.assertIsNotNone(link.closed_at)
        self.assertIsNotNone(group.closed_at)
        (closed,) = self.audits('issue_group_closed')
        self.assertEqual((closed.target_type, closed.target_id), ('issue_group', str(group_id)))
        (auto,) = self.audits('issue_auto_closed')
        self.assertEqual((auto.target_type, auto.target_id), ('issue_group', str(group_id)))
        # nothing more to do: the same change again is no second close and no second comment
        from utils.async_sync import trigger_finding_sync
        trigger_finding_sync(second)
        self.deliver()
        self.assertEqual((len(self.calls('close_issue')), len(self.tracker.comments())), (1, 1))

    def test_several_changes_staged_for_one_group_are_one_tracker_change(self):
        group_id, findings = self.group_with_issue(3)
        for finding in findings:
            self.change(finding, deliver=False)
        self.assertEqual(len(self.sync_rows()), 3)
        counts = self.deliver()
        self.assertEqual((len(self.calls('close_issue')), len(self.tracker.comments())), (1, 1))
        self.assertEqual(counts['synced'], 1)
        self.assertEqual(counts['failed'], 0)

    def test_a_partly_closed_group_stays_open(self):
        group_id, (first, second) = self.group_with_issue()
        self.change(first, 'false_p')
        self.assertEqual((self.calls('close_issue'), self.tracker.comments()), ([], []))
        self.assertEqual((self.group_link(group_id).status, self.group_row(group_id).state), ('opened', 'open'))

    def test_the_close_reason_is_mitigated_when_all_are_and_the_first_other_one_otherwise(self):
        self.tracker = ReasonTracker()
        group_id, (a, b) = self.group_with_issue()
        self.change(a)
        self.change(b)
        self.assertEqual(self.tracker.reasons, ['mitigated'])
        # a second group: one mitigated, one false positive -> the reason that is not mitigated
        group2, (c, d) = self.group_with_issue(2, component='other-lib', version='1.0')
        self.change(c)
        self.change(d, 'false_p')
        self.assertEqual(self.tracker.reasons, ['mitigated', 'false_p'])
        # a third: two different non-mitigated reasons -> the first in finding order
        group3, (e, f) = self.group_with_issue(2, component='third-lib', version='3.0')
        self.change(f, 'duplicate')
        self.change(e, 'out_of_scope')
        self.assertEqual(self.tracker.reasons[-1], 'out_of_scope')

    def test_a_member_open_again_reopens_the_issue_with_one_comment_naming_it(self):
        group_id, (first, second) = self.group_with_issue()
        self.change(first)
        self.change(second)
        self.assertEqual(self.group_row(group_id).state, 'closed')
        self.assertTrue(self.reopen(second))
        (reopen,) = self.calls('reopen_issue')
        self.assertEqual(reopen[1:], (PROJECT, self.group_link(group_id).issue_number))
        reopen_comments = [c for c in self.tracker.comments() if 'Auto-reopened' in c]
        self.assertEqual(len(reopen_comments), 1)
        self.assertIn(f'/finding/{second}', reopen_comments[0])
        self.assertNotIn(f'/finding/{first}', reopen_comments[0])
        link, group = self.group_link(group_id), self.group_row(group_id)
        self.assertEqual((link.status, group.state, group.closed_at), ('opened', 'open', None))
        self.assertEqual(len(self.audits('issue_group_reopened')), 1)
        self.assertEqual(len(self.audits('issue_auto_reopened')), 1)
        self.reopen(first)
        self.assertEqual(len(self.calls('reopen_issue')), 1, 'already open: no second reopen')

    def test_a_time_bound_risk_acceptance_defers_and_a_permanent_one_closes(self):
        group_id, (first, second) = self.group_with_issue()
        self.change(first)
        self.set_finding(second, active=False, risk_accepted=True)
        self.risk_acceptance(second, expiration_date=date.today() + timedelta(days=30))
        from utils.async_sync import trigger_finding_sync
        trigger_finding_sync(second)
        self.deliver()
        self.assertEqual((self.calls('close_issue'), self.group_row(group_id).state), ([], 'open'))
        from models.native import NativeRiskAcceptance
        self.db.session.query(NativeRiskAcceptance).update({'expiration_date': None})
        self.db.session.commit()
        trigger_finding_sync(second)
        self.deliver()
        self.assertEqual(len(self.calls('close_issue')), 1)
        self.assertEqual(self.group_row(group_id).state, 'closed')

    def test_a_refused_close_is_retried_and_posts_nothing(self):
        from services.issue_group_sync_service import sync_issue_group
        from services.issue_sync_service import SYNC_CLOSED, SYNC_FAILED
        group_id, (first, second) = self.group_with_issue()
        self.tracker.results['close_issue'] = (False, 'the tracker said no')
        self.change(first)
        self.change(second)
        self.assertEqual((self.group_link(group_id).status, self.tracker.comments()), ('opened', []))
        row = self.sync_rows()[-1]
        self.assertIn(row.status, ('failed', 'pending'))
        self.assertEqual(self.group_row(group_id).state, 'closed', "the group's own state is already right")
        self.tracker.results['close_issue'] = (True, '')
        errors = []
        self.assertEqual(sync_issue_group(self.app, group_id, tracker_factory=lambda key: self.tracker,
                                          errors=errors), SYNC_CLOSED)
        self.assertEqual((self.group_link(group_id).status, len(self.tracker.comments())), ('closed', 1))
        self.assertEqual(errors, [])

    def test_a_comment_the_tracker_refuses_is_owed_from_the_queue_and_posted_once(self):
        from services.issue_delivery_service import DESTINATION, EVENT_COMMENT
        group_id, (first, second) = self.group_with_issue()
        self.tracker.results['add_comment'] = (False, 'comments are down')
        self.change(first)
        self.change(second)
        self.assertEqual(self.group_link(group_id).status, 'closed', 'the issue is closed whatever the comment did')
        (owed,) = [r for r in self.rows(destination=DESTINATION, event_type=EVENT_COMMENT)
                   if r.aggregate_type == 'issue_group']
        self.assertEqual(owed.aggregate_id, group_id)
        self.tracker.results['add_comment'] = (True, '')
        from services.issue_delivery_service import Pacer, deliver_issue_obligations
        from tests.test_intg_02_outbox_delivery import FakeClock
        clock = FakeClock()
        deliver_issue_obligations(self.app, pacer=Pacer(clock=clock, sleep=clock.sleep), clock=clock, owner='later',
                                  recover=False, now=naive_utc_now() + timedelta(hours=3),
                                  get_tracker=lambda tracker_type, connection_id=None: self.tracker)
        posted = [c for c in self.tracker.comments() if 'Auto-closed' in c]
        self.assertGreaterEqual(len(posted), 2, 'the refused attempt and the retry reached the tracker')
        (entry,) = self.audits('issue_comment_posted')
        self.assertEqual((entry.target_type, entry.target_id), ('issue_group', str(group_id)))


class SyncPathsTest(LifecycleCase):

    def test_the_lifecycle_outbox_row_of_a_member_is_its_groups_sync(self):
        from services import outbox_service
        group_id, (first, second) = self.group_with_issue()
        self.close_finding(first)
        self.close_finding(second)
        outbox_service.enqueue_committed(self.db.engine, event_type='finding_status_changed',
                                         event_key=f'lifecycle:{first}:1', destinations=['issue'],
                                         payload={'finding_id': first}, aggregate_type='finding',
                                         aggregate_id=first)
        counts = self.deliver()
        self.assertEqual(counts['retired'], 0, 'a member owes its group; the row is not retired as owing nothing')
        self.assertEqual(len(self.calls('close_issue')), 1)
        self.assertEqual(self.group_row(group_id).state, 'closed')

    def test_a_finding_outside_every_group_stages_nothing(self):
        from utils.async_sync import trigger_finding_sync
        self.group_with_issue()
        free = self.make_finding('free')
        self.assertFalse(trigger_finding_sync(free))
        self.assertEqual(self.sync_rows(), [])

    def test_a_group_without_a_linked_issue_stages_nothing(self):
        from utils.async_sync import trigger_finding_sync
        finding = self.sca_finding(cve='CVE-2021-1')
        self.make_rule(grouping='component_version')
        self.run_rules()                      # the creation is owed, not delivered
        self.assertFalse(trigger_finding_sync(finding))

    def test_the_sweep_stages_a_group_that_differs_once_and_not_while_it_waits(self):
        from services import issue_drift_service as drift
        group_id, (first, second) = self.group_with_issue()
        self.close_finding(first)
        self.close_finding(second)            # no trigger: the sweep is the safety net
        self.assertEqual(drift.drifted_groups(self.db.session), [group_id])
        self.assertEqual(drift.stage_drifted_groups(self.db.session), [group_id])
        self.assertEqual(drift.drifted_groups(self.db.session), [], 'its sync is waiting')
        self.deliver()
        self.assertEqual(len(self.calls('close_issue')), 1)
        self.assertEqual(drift.drifted_groups(self.db.session), [])
        self.reopen_finding(first)
        self.assertEqual(drift.drifted_groups(self.db.session), [group_id], 'wants open again')
        drift.stage_drifted_groups(self.db.session)
        self.deliver()
        self.assertEqual(len(self.calls('reopen_issue')), 1)
        self.assertEqual(drift.drifted_groups(self.db.session), [])

    def test_the_sweep_leaves_a_group_with_only_deferred_members_and_an_unsupported_link_alone(self):
        from services import issue_drift_service as drift
        group_id, (first, second) = self.group_with_issue()
        self.close_finding(first)
        self.set_finding(second, active=False, risk_accepted=True)
        self.risk_acceptance(second, expiration_date=date.today() + timedelta(days=30))
        self.assertEqual(drift.drifted_groups(self.db.session), [], 'a deferral is not a resolution')
        self.close_finding(second)
        self.assertEqual(drift.drifted_groups(self.db.session), [group_id])
        from models.dashboard import IssueLink
        self.db.session.query(IssueLink).filter_by(group_id=group_id).update({'last_error_class': 'unsupported'})
        self.db.session.commit()
        self.assertEqual(drift.drifted_groups(self.db.session), [])

    def test_the_issue_sync_sweep_includes_the_groups(self):
        from services.issue_sync_service import sync_issue_status
        group_id, (first, second) = self.group_with_issue()
        self.close_finding(first)
        self.close_finding(second)
        sync_issue_status(self.app)
        self.assertEqual(len(self.sync_rows()), 1)
        self.deliver()
        self.assertEqual(self.group_row(group_id).state, 'closed')


class ClosedGroupTest(LifecycleCase):
    """K60 a: a closed group takes no new member; the next finding of its component opens a new group, whose issue points
    back at the old one. A closed group's member that reopens while a newer group is open moves to it."""

    def close_group(self):
        group_id, findings = self.group_with_issue()
        for finding in findings:
            self.change(finding)
        self.assertEqual(self.group_row(group_id).state, 'closed')
        return group_id, findings

    def test_a_new_finding_of_a_closed_groups_component_opens_a_new_group_that_points_back(self):
        old_id, old_findings = self.close_group()
        from services.integrations import connections
        old_link = self.group_link(old_id)
        connection, _reason = connections.select(old_link.tracker_type or 'gitlab', 'issues')
        # R12D-04: the line is built from the connection and the issue number, not copied from the stored address.
        old_url = f'{connection.web_url.rstrip("/")}/{old_link.tracker_project_ref}/-/issues/{old_link.issue_number}'
        comments_before = len(self.tracker.comments())
        newer = self.sca_finding(cve='CVE-2021-9999')
        self.run_rules()
        old, new = self.groups()
        self.assertEqual((old.state, new.state), ('closed', 'open'))
        self.assertEqual(self.members(old.id), sorted(old_findings))
        self.assertEqual(self.members(new.id), [newer])
        self.deliver()
        creates = self.calls('create_issue')
        self.assertEqual(len(creates), 2)
        body = creates[-1][3]
        self.assertIn('Previous issue', body)
        self.assertIn(old_url, body)
        self.assertNotIn('Previous issue', creates[0][3])
        self.assertEqual(len(self.tracker.comments()), comments_before, 'the closed issue is not touched')
        self.assertEqual(self.group_link(old.id).status, 'closed')

    def test_a_reopened_member_of_a_closed_group_moves_to_the_open_newer_group(self):
        old_id, (first, second) = self.close_group()
        newer = self.sca_finding(cve='CVE-2021-9999')
        self.run_rules()
        self.deliver()
        old, new = self.groups()
        reopens_before = len(self.calls('reopen_issue'))
        self.reopen(first)
        self.assertEqual(len(self.calls('reopen_issue')), reopens_before, "the old issue stays closed")
        self.assertEqual(self.group_row(old.id).state, 'closed')
        self.assertEqual(self.members(old.id), [second])
        self.assertEqual(self.members(new.id), sorted([first, newer]))
        self.assertEqual((self.group_row(old.id).member_count, self.group_row(new.id).member_count), (1, 2))
        self.deliver()          # the announcing comment was staged during the run: the next run delivers it
        announced = [c for c in self.tracker.comments() if f'/finding/{first}' in c and 'Added to this issue' in c]
        self.assertEqual(len(announced), 1)
        (moved,) = self.audits('issue_group_members_moved')
        self.assertEqual(moved.target_id, str(old.id))
        # the moved member now follows the newer group
        self.close_finding(first)
        self.close_finding(newer)
        from utils.async_sync import trigger_finding_sync
        trigger_finding_sync(first)
        self.deliver()
        self.assertEqual(self.group_row(new.id).state, 'closed')
        self.assertEqual(self.group_link(new.id).status, 'closed')

    def test_a_closed_group_reopens_when_no_newer_group_is_open(self):
        old_id, (first, second) = self.close_group()
        self.reopen(first)
        self.assertEqual(self.group_row(old_id).state, 'open')
        self.assertEqual(self.group_link(old_id).status, 'opened')
        self.assertEqual(len(self.groups()), 1)


class DeletionTest(LifecycleCase):

    def _delete(self, finding_ids):
        from sqlalchemy import select
        from models.native import NativeFinding
        from services.finding_deletion_service import delete_findings_in_scope
        scope = select(NativeFinding.id).where(NativeFinding.id.in_(finding_ids))
        delete_findings_in_scope(self.db.session, scope)
        self.db.session.commit()

    def test_deleting_some_members_corrects_the_count_and_syncs_the_group(self):
        group_id, (first, second, third) = self.group_with_issue(3)
        self._delete([first])
        self.assertEqual(self.members(group_id), sorted([second, third]))
        self.assertEqual(self.group_row(group_id).member_count, 2)
        (row,) = self.sync_rows()
        self.assertEqual((row.aggregate_type, row.aggregate_id), ('issue_group', group_id))
        self.deliver()
        self.assertEqual((self.calls('close_issue'), self.group_row(group_id).state), ([], 'open'))

    def test_a_group_left_without_members_closes_with_its_issue(self):
        group_id, (first, second) = self.group_with_issue()
        self._delete([first, second])
        self.assertEqual(self.members(group_id), [])
        self.deliver()
        self.assertEqual(len(self.calls('close_issue')), 1)
        (comment,) = self.tracker.comments()
        self.assertIn('no findings left', comment)
        self.assertEqual((self.group_row(group_id).state, self.group_link(group_id).status), ('closed', 'closed'))

    def test_a_group_without_an_issue_and_without_members_closes_without_a_tracker(self):
        finding = self.sca_finding(cve='CVE-2021-1')
        self.make_rule(grouping='component_version')
        self.run_rules()
        (group,) = self.groups()
        self._delete([finding])
        self.deliver()
        self.assertEqual(self.group_row(group.id).state, 'closed')
        self.assertEqual(self.tracker.calls, [])


class K8aTest(LifecycleCase):
    """What a person does on the tracker is read and shown; no finding changes because of it."""

    def test_the_issue_closed_on_the_tracker_leaves_every_member_open_and_is_not_reopened_or_closed_again(self):
        from models.dashboard import IssueLink
        from models.native import NativeFinding
        group_id, (first, second) = self.group_with_issue()
        self.db.session.query(IssueLink).filter_by(group_id=group_id).update(
            {'tracker_state': 'closed', 'tracker_state_source': 'poll', 'tracker_state_at': naive_utc_now()})
        self.db.session.commit()
        from services import issue_drift_service as drift
        self.assertEqual(drift.drifted_groups(self.db.session), [], 'the tracker differing is not our drift')
        from utils.async_sync import trigger_finding_sync
        trigger_finding_sync(first)
        self.deliver()
        self.assertEqual(self.tracker.names().count('close_issue') + self.tracker.names().count('reopen_issue'), 0)
        for finding_id in (first, second):
            row = self.db.session.get(NativeFinding, finding_id)
            self.assertTrue(row.active)
        link = self.group_link(group_id)
        self.assertEqual((link.status, link.tracker_drift), ('opened', 'closed'))

    def test_the_poll_reads_a_groups_row_and_writes_only_the_link(self):
        from models.dashboard import IssueLink
        from models.native import NativeFinding
        from services.tracker_poll_service import poll_connection
        group_id, (first, _second) = self.group_with_issue()
        link = self.group_link(group_id)
        number = link.issue_number
        self.db.session.query(IssueLink).filter_by(group_id=group_id).update({'connection_id': self.connection.id})
        self.db.session.commit()
        seen = []

        class Reader:
            def is_configured(self):
                return True

            def get_issue_states(self, project_ref, numbers, max_requests=None):
                seen.append((project_ref, list(numbers)))
                return True, {n: {'state': 'closed', 'detail': None, 'changed_at': None} for n in numbers}

            def get_issue_state(self, project_ref, number):
                return True, {'state': 'closed', 'detail': None, 'changed_at': None}

        poll_connection(self.connection, tracker=Reader(), now=naive_utc_now())
        self.assertEqual(seen, [(PROJECT, [number])])
        link = self.group_link(group_id)
        self.assertEqual((link.tracker_state, link.tracker_state_source, link.tracker_drift), ('closed', 'poll',
                                                                                              'closed'))
        self.assertTrue(self.db.session.get(NativeFinding, first).active)


if __name__ == '__main__':
    unittest.main()
