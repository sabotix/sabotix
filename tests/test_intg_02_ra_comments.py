"""INTG-02 part B, R3: the risk acceptance's comment and due date go through the delivery queue.

`approve_request` posted the "Risk Accepted until ..." comment and pushed the issue's due date inside the request,
and the expiry (scheduled and manual) posted its comment the same way: a slow or refusing tracker held the approval,
and a refused write was logged once and lost. `sync_risk_acceptance_issue_comment` now stages two obligations
(`issue_comment`, `issue_due_date`) that the minute job delivers and retries; the due date is owed only on a
tracker that can take one. The tracker is a recording fake; nothing waits.
"""
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.test_intg_02_outbox_delivery import PROJECT, _DeliveryCase


class _RiskAcceptanceCase(_DeliveryCase):
    """The delivery case plus a requester and an approver on the project (test_risk_approval_service's shape)."""

    def setUp(self):
        super().setUp()
        from models import User
        from models.native import NativeAppUser, NativeProjectMember
        self.finding('seed')                    # builds the project
        self.requester = User(id='intg02b-requester', name='Requester', email='requester@intg02b.test')
        self.requester.role = 'user'
        self.approver = User(id='intg02b-approver', name='Approver', email='approver@intg02b.test')
        self.approver.role = 'user'
        self.db.session.add_all([self.requester, self.approver])
        self.db.session.flush()
        for user in (self.requester, self.approver):
            self.db.session.add(NativeAppUser(email=user.email, first_name=user.name, last_name='',
                                              username=user.id))
        self.db.session.add(NativeProjectMember(product_id=self.project_id, user_id=self.requester.id,
                                                access_level='developer'))
        self.db.session.add(NativeProjectMember(product_id=self.project_id, user_id=self.approver.id,
                                                access_level='maintainer'))
        self.db.session.commit()
        from services.findings_service import FindingsService
        self.dojo_service = FindingsService(self.db.session)

    def approve(self, finding_id, *, expiration_date, proof='accepted for now'):
        from services.risk_approval_service import approve_request, create_pending_request
        ra, skipped = create_pending_request(self.db.session, self.requester, self.dojo_service, [finding_id],
                                             name='RA', proof=proof, expiration_date=expiration_date)
        self.assertEqual(skipped, [])
        ok, reason = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertTrue(ok, reason)
        return ra

    def actor(self):
        from utils.audit import system_actor
        return system_actor('intg02b test')


class ApprovalTest(_RiskAcceptanceCase):

    def test_a_time_bound_approval_queues_the_comment_and_the_due_date_and_does_not_call_the_tracker(self):
        from services.issue_delivery_service import EVENT_COMMENT, EVENT_DUE_DATE, EVENT_SYNC
        fid = self.finding()
        self.link(fid, number='7')
        expiry = date.today() + timedelta(days=30)

        self.approve(fid, expiration_date=expiry, proof='accepted for now')

        self.assertEqual(self.tracker.calls, [], 'the approval request waited for no tracker')
        by_type = {row.event_type: row for row in self.rows()}
        self.assertEqual(set(by_type), {EVENT_SYNC, EVENT_COMMENT, EVENT_DUE_DATE})
        self.assertIn('Risk Accepted', by_type[EVENT_COMMENT].payload_json)
        self.assertIn(expiry.isoformat(), by_type[EVENT_COMMENT].payload_json)
        self.assertIn('accepted for now', by_type[EVENT_COMMENT].payload_json)
        self.assertIn(expiry.isoformat(), by_type[EVENT_DUE_DATE].payload_json)

        counts = self.deliver()

        self.assertEqual({row.status for row in self.rows()}, {'delivered'})
        comment = next(call for call in self.tracker.calls if call[0] == 'add_comment')
        self.assertEqual((comment[1], comment[2]), (PROJECT, '7'))
        self.assertIn('Risk Accepted', comment[3])
        self.assertIn(f'until **{expiry.isoformat()}**', comment[3])
        self.assertIn('approved by Approver', comment[3])
        self.assertIn('Justification: accepted for now', comment[3])
        self.assertIn(('update_issue_due_date', PROJECT, '7', expiry.isoformat()), self.tracker.calls)
        # The issue stays open: a time-bound acceptance is a deferral (the sync's own rule, unchanged).
        self.assertNotIn('close_issue', self.tracker.names())
        self.assertEqual(self.link_of(fid).status, 'opened')
        self.assertEqual(counts['commented'], 2)

    def test_a_permanent_approval_queues_no_comment_and_the_sync_closes_the_issue(self):
        from services.issue_delivery_service import EVENT_COMMENT, EVENT_DUE_DATE, EVENT_SYNC
        fid = self.finding()
        self.link(fid, number='9')
        self.approve(fid, expiration_date=None, proof='accepted forever')
        self.assertEqual({row.event_type for row in self.rows()}, {EVENT_SYNC})
        self.assertEqual(self.rows(event_type=EVENT_COMMENT) + self.rows(event_type=EVENT_DUE_DATE), [])
        self.deliver()
        self.assertEqual(self.tracker.names(), ['close_issue', 'add_comment'])
        self.assertIn('Permanently Risk Accepted', self.tracker.comments()[0])
        self.assertEqual(self.link_of(fid).status, 'closed')

    def test_a_finding_without_a_linked_issue_owes_nothing(self):
        from services.issue_delivery_service import EVENT_COMMENT, EVENT_DUE_DATE
        fid = self.finding()
        self.approve(fid, expiration_date=date.today() + timedelta(days=30))
        self.assertEqual(self.rows(event_type=EVENT_COMMENT) + self.rows(event_type=EVENT_DUE_DATE), [])


class ExpiryTest(_RiskAcceptanceCase):

    def _expired_acceptance(self, fid, *, restart_sla=False):
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        ra = NativeRiskAcceptance(name='ended', status='approved', expiration_date=date.today() - timedelta(days=1),
                                  reactivate_expired=True, restart_sla_expired=restart_sla)
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=fid))
        from models.native import NativeFinding
        row = self.db.session.get(NativeFinding, fid)
        row.active, row.risk_accepted = False, True
        self.db.session.commit()
        return ra

    def test_the_scheduled_expiry_queues_the_expired_comment_and_the_new_due_date(self):
        from services.finding_state_service import expire_risk_acceptances
        from services.issue_delivery_service import EVENT_COMMENT, EVENT_DUE_DATE
        fid = self.finding()
        self.link(fid, number='11')
        self._expired_acceptance(fid, restart_sla=True)

        stats = expire_risk_acceptances(self.db.session, actor=self.actor())

        self.assertEqual((stats['expired_ras_found'], stats['findings_reopened']), (1, 1))
        self.assertEqual(self.tracker.calls, [], 'the expiry waited for no tracker')
        (comment,) = self.rows(event_type=EVENT_COMMENT)
        self.assertIn('Risk Acceptance expired', comment.payload_json)
        due_rows = self.rows(event_type=EVENT_DUE_DATE)
        self.assertEqual(len(due_rows), 1 if stats['sla_restarted'] else 0)

        self.deliver()

        self.assertIn('add_comment', self.tracker.names())
        body = self.tracker.comments()[-1]
        self.assertIn('Risk Acceptance expired', body)
        if stats['sla_restarted']:
            self.assertIn('new due date', body)
            self.assertIn('update_issue_due_date', self.tracker.names())
        self.assertEqual({row.status for row in self.rows()}, {'delivered'})

    def test_the_manual_expiry_queues_its_comment(self):
        from services.finding_state_service import manual_expire_risk_acceptance
        from services.issue_delivery_service import EVENT_COMMENT
        from models.native import NativeRiskAcceptance
        fid = self.finding()
        self.link(fid, number='12')
        ra = NativeRiskAcceptance(name='ending now', status='approved',
                                  expiration_date=date.today() + timedelta(days=10), reactivate_expired=True)
        self.db.session.add(ra)
        self.db.session.flush()
        from models.native import NativeFinding, NativeRiskAcceptanceFinding
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=fid))
        row = self.db.session.get(NativeFinding, fid)
        row.active, row.risk_accepted = False, True
        self.db.session.commit()

        ok, _message, reopened = manual_expire_risk_acceptance(self.db.session, ra.id, actor=self.actor())

        self.assertTrue(ok)
        self.assertEqual(reopened, [fid])
        self.assertEqual(self.tracker.calls, [])
        (comment,) = self.rows(event_type=EVENT_COMMENT)
        self.assertIn('manually expired', comment.payload_json)
        self.deliver()
        self.assertIn('manually expired', self.tracker.comments()[-1])


class StagingRulesTest(_DeliveryCase):

    def stage(self, fid, message='Risk Accepted until 2026-12-31', due_date='2026-12-31'):
        from services.issue_sync_service import sync_risk_acceptance_issue_comment
        return sync_risk_acceptance_issue_comment(fid, message, due_date=due_date)

    def test_a_comment_and_a_due_date_are_two_obligations(self):
        from services.issue_delivery_service import DESTINATION, EVENT_COMMENT, EVENT_DUE_DATE
        fid = self.finding()
        link_id = self.link(fid, number='42')
        self.assertEqual(self.stage(fid), 2)
        rows = self.rows(destination=DESTINATION)
        self.assertEqual([row.event_type for row in rows], [EVENT_COMMENT, EVENT_DUE_DATE])
        self.assertTrue(all(row.aggregate_id == fid and f'"link_id": {link_id}' in row.payload_json for row in rows))
        self.assertEqual(self.tracker.calls, [])

    def test_no_due_date_no_due_obligation(self):
        from services.issue_delivery_service import EVENT_COMMENT
        fid = self.finding()
        self.link(fid)
        self.assertEqual(self.stage(fid, 'Risk Accepted indefinitely', due_date=None), 1)
        self.assertEqual([row.event_type for row in self.rows()], [EVENT_COMMENT])

    def test_a_due_date_is_owed_only_on_a_tracker_that_takes_one(self):
        from services.issue_delivery_service import EVENT_COMMENT, supports_due_date
        self.assertTrue(supports_due_date('gitlab'))
        self.assertTrue(supports_due_date('jira'), 'INTG-05 part C: Jira takes the due date')
        self.assertFalse(supports_due_date('github'))
        self.assertFalse(supports_due_date('azure_devops'))
        self.assertFalse(supports_due_date('nonsense'))
        fid = self.finding()
        self.link(fid, tracker_type='azure_devops', project_ref='org/proj', number='7')
        self.assertEqual(self.stage(fid), 1)
        self.assertEqual([row.event_type for row in self.rows()], [EVENT_COMMENT])
        self.deliver()
        self.assertEqual(self.tracker.names(), ['add_comment'])

    def test_no_link_and_a_closed_link_queue_nothing(self):
        fid = self.finding()
        self.assertEqual(self.stage(fid), 0)
        closed = self.finding('closed link')
        self.link(closed, status='closed')
        self.assertEqual(self.stage(closed), 0)
        creating = self.finding('creating')
        from models.dashboard import IssueLink, LINK_CREATING
        self.db.session.add(IssueLink(finding_id=creating, tracker_type='gitlab', tracker_project_ref=PROJECT,
                                      link_state=LINK_CREATING, status='opened'))
        self.db.session.commit()
        self.assertEqual(self.stage(creating), 0)
        self.assertEqual(self.rows(), [])


class DeliveryRulesTest(_DeliveryCase):

    def stage(self, fid, due_date='2026-12-31'):
        from services.issue_sync_service import sync_risk_acceptance_issue_comment
        return sync_risk_acceptance_issue_comment(fid, 'Risk Accepted until 2026-12-31', due_date=due_date)

    def test_a_refused_due_date_does_not_post_the_comment_again(self):
        from services import outbox_service
        from services.issue_delivery_service import EVENT_DUE_DATE
        fid = self.finding()
        self.link(fid, number='42')
        self.stage(fid)
        self.tracker.results['update_issue_due_date'] = (False, 'GitLab returned HTTP 502 (reference 0123456789ab).')
        now = outbox_service._now()

        self.deliver(now=now)

        self.assertEqual(self.tracker.names(), ['add_comment', 'update_issue_due_date'])
        (due,) = self.rows(event_type=EVENT_DUE_DATE)
        self.assertEqual((due.status, due.attempts), ('failed', 1))
        self.assertIn('due date refused', due.last_error)

        self.tracker.results['update_issue_due_date'] = (True, '')
        self.deliver(now=now + timedelta(seconds=max(outbox_service.BACKOFF_SCHEDULE) + 1))

        self.assertEqual(self.tracker.names(), ['add_comment', 'update_issue_due_date', 'update_issue_due_date'])
        self.assertEqual({row.status for row in self.rows()}, {'delivered'})

    def test_a_refused_comment_is_retried_and_the_due_date_is_not_written_again(self):
        from services import outbox_service
        from services.issue_delivery_service import EVENT_COMMENT
        fid = self.finding()
        self.link(fid, number='42')
        self.stage(fid)
        self.tracker.results['add_comment'] = (False, 'Error 429: slow down')
        now = outbox_service._now()

        self.deliver(now=now)

        (comment,) = self.rows(event_type=EVENT_COMMENT)
        self.assertEqual(comment.status, 'failed')
        self.assertIn('comment refused: Error 429', comment.last_error)
        self.assertEqual(self.tracker.names().count('update_issue_due_date'), 1)

        self.tracker.results['add_comment'] = (True, '')
        self.deliver(now=now + timedelta(seconds=max(outbox_service.BACKOFF_SCHEDULE) + 1))

        self.assertEqual(self.tracker.names().count('add_comment'), 2)
        self.assertEqual(self.tracker.names().count('update_issue_due_date'), 1)
        self.assertEqual({row.status for row in self.rows()}, {'delivered'})

    def test_the_comment_of_a_link_that_is_gone_is_retired(self):
        from models.dashboard import IssueLink
        fid = self.finding()
        self.link(fid)
        self.stage(fid)
        self.db.session.query(IssueLink).delete()
        self.db.session.commit()
        counts = self.deliver()
        self.assertEqual(self.tracker.calls, [])
        self.assertEqual({row.status for row in self.rows()}, {'delivered'})
        self.assertEqual(counts['skipped'], 2)

    def test_the_comment_goes_to_the_links_current_issue(self):
        """The row names the link; the issue number and project are read from the link at delivery."""
        from models.dashboard import IssueLink
        fid = self.finding()
        link_id = self.link(fid, number='42')
        self.stage(fid, due_date=None)
        link = self.db.session.get(IssueLink, link_id)
        link.issue_number, link.tracker_project_ref = '43', 'grp/moved'
        self.db.session.commit()
        self.deliver()
        self.assertEqual(self.tracker.calls[0][:3], ('add_comment', 'grp/moved', '43'))


if __name__ == '__main__':
    unittest.main()
