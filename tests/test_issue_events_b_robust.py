"""ISSUE-EVENTS-01 part B: a linked issue closes and reopens on the robust-active rule.

`sync_single_finding` (in code, `FindingsService.is_robust_active`) and `issue_drift_service.close_clauses` (in SQL,
`FindingsService._robust_active_filter()`) used to decide on `compute_effective_finding_state`. The two rules differ
only on inconsistent flags, and those are the cases here: an issue is never closed for a finding that is still open
by the robust rule, and never reopened for one that is not. A time-bound risk acceptance still defers; a permanent
one still closes; a mitigated finding closes with `Mitigated`. The sweep's query and the sync give one answer for
every case, and an SCA group follows the same rule through `close_clauses`.
"""
import os
import sys
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg02c_support import PartCCase  # noqa: E402


class RecordingTracker:
    """Records what `sync_single_finding` writes; every call succeeds."""

    def __init__(self):
        self.calls = []
        self.comments = []

    def close_issue(self, project_ref, number):
        self.calls.append('close')
        return True, ''

    def reopen_issue(self, project_ref, number):
        self.calls.append('reopen')
        return True, ''

    def add_comment(self, project_ref, number, body):
        self.comments.append(body)
        return True, ''


class RobustActiveRuleTest(PartCCase):

    def setUp(self):
        super().setUp()
        self.use_fake_findings_service()

    def set_flags(self, finding_id, **columns):
        """Write the flags directly: the inconsistent states the helper `finding()` cannot make."""
        from models.native import NativeFinding
        row = self.db.session.get(NativeFinding, finding_id)
        for name, value in columns.items():
            setattr(row, name, value)
        self.db.session.commit()

    def sync(self, finding_id):
        tracker = RecordingTracker()
        from services.issue_sync_service import sync_single_finding
        sync_single_finding(self.app, finding_id, tracker_factory=lambda _key: tracker)
        return tracker

    def drift(self, finding_id):
        from services.issue_drift_service import drifted_links
        return {fid: wanted for _link, fid, wanted in drifted_links(self.db.session)}.get(finding_id)

    def check(self, finding_id, *, sync_calls, drift):
        """The sweep's query is read before the sync acts; both must say the same."""
        self.assertEqual(self.drift(finding_id), drift)
        tracker = self.sync(finding_id)
        self.assertEqual(tracker.calls, sync_calls)
        return tracker

    # -- active = False with every flag clear: robust-inactive, effective-active ------------------------------------

    def test_an_inactive_finding_with_no_flag_closes_its_open_issue(self):
        fid = self.finding()
        self.set_flags(fid, active=False)
        self.link(fid, status='opened')
        tracker = self.check(fid, sync_calls=['close'], drift='closed')
        self.assertIn('**Inactive**', tracker.comments[0])
        self.assertEqual(self.link_of(fid).status, 'closed')

    def test_an_inactive_finding_with_no_flag_does_not_reopen_its_closed_issue(self):
        fid = self.finding()
        self.set_flags(fid, active=False)
        self.link(fid, status='closed')
        self.check(fid, sync_calls=[], drift=None)
        self.assertEqual(self.link_of(fid).status, 'closed')

    # -- active = True, risk_accepted = False, a live approved acceptance row: robust-active, effective-inactive ----

    def test_an_active_finding_beside_a_live_acceptance_row_keeps_its_open_issue(self):
        for expiry in (None, date.today() + timedelta(days=30)):
            fid = self.finding(f'row only {expiry}')
            self.risk_acceptance(fid, expiration_date=expiry)
            self.link(fid, status='opened')
            self.check(fid, sync_calls=[], drift=None)
            self.assertEqual(self.link_of(fid).status, 'opened')

    def test_an_active_finding_beside_a_live_acceptance_row_reopens_its_closed_issue(self):
        fid = self.finding()
        self.risk_acceptance(fid, expiration_date=None)
        self.link(fid, status='closed')
        tracker = self.check(fid, sync_calls=['reopen'], drift='opened')
        self.assertIn('Auto-reopened', tracker.comments[0])
        self.assertEqual(self.link_of(fid).status, 'opened')

    # -- the risk_accepted flag with no live row: robust-inactive, effective-active ---------------------------------

    def test_the_flag_without_a_live_row_neither_closes_nor_reopens(self):
        past = date.today() - timedelta(days=1)
        opened = self.finding('flag, open issue', risk_accepted=True)
        self.risk_acceptance(opened, expiration_date=past)
        self.link(opened, status='opened')
        self.check(opened, sync_calls=[], drift=None)       # not permanent: a deferral
        closed = self.finding('flag, closed issue', risk_accepted=True)
        self.link(closed, status='closed')
        self.check(closed, sync_calls=[], drift=None)       # not robust-active: no reopen

    # -- what does not change ----------------------------------------------------------------------------------------

    def test_a_time_bound_acceptance_still_defers_the_close(self):
        fid = self.finding(risk_accepted=True)
        self.risk_acceptance(fid, expiration_date=date.today() + timedelta(days=30))
        self.link(fid, status='opened')
        self.check(fid, sync_calls=[], drift=None)
        self.assertEqual(self.link_of(fid).status, 'opened')

    def test_a_permanent_acceptance_still_closes(self):
        fid = self.finding(risk_accepted=True)
        self.risk_acceptance(fid, expiration_date=None)
        self.link(fid, status='opened')
        tracker = self.check(fid, sync_calls=['close'], drift='closed')
        self.assertIn('Permanently Risk Accepted', tracker.comments[0])

    def test_a_mitigated_finding_closes_with_mitigated(self):
        fid = self.finding(mitigated=True)
        self.link(fid, status='opened')
        tracker = self.check(fid, sync_calls=['close'], drift='closed')
        self.assertIn('**Mitigated**', tracker.comments[0])

    def test_a_robust_active_finding_reopens_and_keeps_an_open_issue(self):
        closed, opened = self.finding('a'), self.finding('b')
        self.link(closed, status='closed')
        self.link(opened, status='opened')
        self.check(closed, sync_calls=['reopen'], drift='opened')
        self.check(opened, sync_calls=[], drift=None)

    def test_each_flag_closes_an_open_issue(self):
        for flag in ('false_p', 'out_of_scope', 'duplicate'):
            fid = self.finding(flag, **{flag: True})
            self.link(fid, status='opened')
            self.check(fid, sync_calls=['close'], drift='closed')

    # -- an SCA group reads the same rule ---------------------------------------------------------------------------

    def group_of(self, *finding_ids):
        from models.native import NativeIssueGroup, NativeIssueGroupMember
        group = NativeIssueGroup(project_id=self.project_id, group_key='k' * 8, component_name='log4j-core',
                                 component_version='2.14.1', state='open')
        self.db.session.add(group)
        self.db.session.flush()
        for fid in finding_ids:
            self.db.session.add(NativeIssueGroupMember(group_id=group.id, finding_id=fid))
        self.db.session.commit()
        return group.id

    def test_a_group_wants_open_for_a_member_that_is_robust_active_beside_an_acceptance_row(self):
        from services.issue_group_sync_service import WANT_CLOSE, WANT_OPEN, member_state
        fid = self.finding()
        self.risk_acceptance(fid, expiration_date=None)
        group_id = self.group_of(fid)
        self.assertEqual(member_state(self.db.session, group_id).want, WANT_OPEN)
        self.set_flags(fid, active=False)
        self.assertEqual(member_state(self.db.session, group_id).want, WANT_CLOSE)

    def test_a_group_of_inactive_flagless_members_wants_close(self):
        from services.issue_group_sync_service import WANT_CLOSE, member_state
        first, second = self.finding('one'), self.finding('two')
        self.set_flags(first, active=False)
        self.set_flags(second, active=False)
        group_id = self.group_of(first, second)
        self.assertEqual(member_state(self.db.session, group_id).want, WANT_CLOSE)
