"""INTG-02 part C: the issue sync sweep finds differences and does not write (`services/issue_drift_service.py`).

R4: one query finds the linked issues whose applied state differs from their finding's, and stages a sync for each;
the delivery job makes the change. The query is the SQL form of `sync_single_finding`'s decision, and the first test
holds the two to the same answer over every state a finding can be in (mitigated, false positive, out of scope,
duplicate, risk accepted permanently, for a time, expired, pending, and their mixtures).

K8 (a), organizer 2026-10-04: the tracker's own state of each issue is read and recorded on the link, never applied to
the finding. Since INTG-09 part A1 that read is the tracker poll's (`services/tracker_poll_service.py`; its tests,
the former `ReadBackTest`, are in `tests/test_intg_09_polling.py`), and the sweep makes no tracker request at all.
"""
import os
import sys
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg02c_support import PROJECT, FakeGitLab, FakeResponse, PartCCase  # noqa: E402


class RecordingTracker:
    """Records the writes `sync_single_finding` makes; every one succeeds."""

    SUPPORTS_DUE_DATE = True

    def __init__(self):
        self.calls = []

    def close_issue(self, project_ref, number):
        self.calls.append(('close', number))
        return True, ''

    def reopen_issue(self, project_ref, number):
        self.calls.append(('reopen', number))
        return True, ''

    def add_comment(self, project_ref, number, body):
        return True, ''


class DriftQueryMatchesTheSyncTest(PartCCase):

    def test_the_query_and_the_sync_agree_on_every_state(self):
        from services.issue_drift_service import drifted_links
        from services.issue_sync_service import sync_single_finding
        self.use_fake_findings_service()
        today = date.today()
        future, past = today + timedelta(days=30), today - timedelta(days=1)

        scenarios = {}

        def scenario(name, link_status, ras=(), **flags):
            fid = self.finding(name, **flags)
            for status, expiry in ras:
                self.risk_acceptance(fid, status=status, expiration_date=expiry)
            self.link(fid, status=link_status)
            scenarios[fid] = name

        scenario('active, open issue', 'opened')
        scenario('active, closed issue', 'closed')
        scenario('mitigated, open issue', 'opened', mitigated=True)
        scenario('mitigated, closed issue', 'closed', mitigated=True)
        scenario('false positive', 'opened', false_p=True)
        scenario('out of scope', 'opened', out_of_scope=True)
        scenario('duplicate', 'opened', duplicate=True)
        scenario('permanent acceptance', 'opened', ras=[('approved', None)], risk_accepted=True)
        scenario('time-bound acceptance', 'opened', ras=[('approved', future)], risk_accepted=True)
        scenario('expired acceptance, open issue', 'opened', ras=[('approved', past)], risk_accepted=True)
        scenario('expired acceptance, closed issue', 'closed', ras=[('approved', past)], risk_accepted=True)
        scenario('pending acceptance, closed issue', 'closed', ras=[('pending', None)], risk_accepted=True)
        scenario('false positive and time-bound', 'opened', ras=[('approved', future)], false_p=True,
                 risk_accepted=True)
        scenario('mitigated and time-bound', 'opened', ras=[('approved', future)], mitigated=True,
                 risk_accepted=True)
        scenario('permanent and time-bound', 'opened', ras=[('approved', None), ('approved', future)],
                 risk_accepted=True)
        scenario('acceptance without the flag', 'opened', ras=[('approved', None)])
        scenario('permanent acceptance, closed issue', 'closed', ras=[('approved', None)], risk_accepted=True)

        drifted = {fid: wanted for _link, fid, wanted in drifted_links(self.db.session)}

        disagreements = []
        for fid, name in scenarios.items():
            tracker = RecordingTracker()
            sync_single_finding(self.app, fid, tracker_factory=lambda _t, tr=tracker: tr)
            acted = {'close': 'closed', 'reopen': 'opened'}.get(tracker.calls[0][0]) if tracker.calls else None
            if drifted.get(fid) != acted:
                disagreements.append(f"{name}: query {drifted.get(fid)!r}, sync {acted!r}")
        self.assertEqual(disagreements, [])
        # The matrix is not trivially empty: both directions occur.
        self.assertIn('opened', drifted.values())
        self.assertIn('closed', drifted.values())


class SweepStagesInsteadOfWritingTest(PartCCase):

    def setUp(self):
        super().setUp()
        self.use_fake_findings_service()
        self.gitlab = FakeGitLab().install(self)
        self.gitlab.projects.add(PROJECT)

    def sweep(self, **kwargs):
        from services.issue_sync_service import sync_issue_status
        from services.job_health_service import JobOutcome
        outcome = JobOutcome()
        walked = sync_issue_status(self.app, outcome=outcome, **kwargs)
        return walked, outcome

    def test_a_difference_is_queued_and_nothing_is_written(self):
        from services.issue_delivery_service import DESTINATION, EVENT_SYNC
        mitigated = self.finding('fixed', mitigated=True)
        self.link(mitigated, status='opened')
        self.gitlab.issues[(PROJECT, str(mitigated))] = 'opened'
        in_step = self.finding('open')
        self.link(in_step, status='opened')
        self.gitlab.issues[(PROJECT, str(in_step))] = 'opened'

        walked, outcome = self.sweep()

        self.assertEqual(walked, 2)
        self.assertEqual(self.gitlab.writes(), [], 'the sweep wrote to the tracker')
        (row,) = self.rows(destination=DESTINATION)
        self.assertEqual((row.event_type, row.aggregate_id), (EVENT_SYNC, mitigated))
        self.assertEqual((outcome.processed, outcome.succeeded, outcome.failed), (2, 2, 0))
        self.assertEqual(self.link_of(mitigated).status, 'opened', 'the sweep changed the link itself')

    def test_a_waiting_sync_is_not_queued_twice(self):
        from services.issue_delivery_service import DESTINATION
        fid = self.finding('fixed', mitigated=True)
        self.link(fid)
        self.gitlab.issues[(PROJECT, str(fid))] = 'opened'
        self.sweep()
        self.sweep()
        self.assertEqual(len(self.rows(destination=DESTINATION)), 1)

    def test_a_change_the_tracker_cannot_make_is_not_queued(self):
        from services.issue_drift_service import drifted_links
        fid = self.finding('active again')
        self.link(fid, status='closed', tracker_type='github', project_ref='o/r', last_error_class='unsupported')
        self.assertEqual(drifted_links(self.db.session), [])

    def test_the_delivery_then_makes_the_change_once(self):
        from services.issue_delivery_service import deliver_issue_obligations
        from tests.intg02c_support import NoSleepPacer
        fid = self.finding('fixed', mitigated=True)
        self.link(fid)
        self.gitlab.issues[(PROJECT, str(fid))] = 'opened'
        self.sweep()
        counts = deliver_issue_obligations(self.app, owner='w1', pacer=NoSleepPacer())
        self.assertEqual(counts['synced'], 1)
        self.assertEqual(self.gitlab.issues[(PROJECT, str(fid))], 'closed')
        self.assertEqual(self.link_of(fid).status, 'closed')
        self.assertEqual(len(self.audits('issue_auto_closed', fid)), 1)
