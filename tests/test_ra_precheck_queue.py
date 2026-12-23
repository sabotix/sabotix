"""
tests/test_ra_precheck_queue.py — AI-REVIEW-BULK-01-F1: the advisory AI precheck of a risk acceptance request is
queued as durable work, not started as a thread per finding.

Verifies:
1. A large request (60 findings) writes one pending review row and one durable job per finding and starts no thread
   (`_dispatch_job` and `threading.Thread` are never reached).
2. A request over a few findings queues exactly one job per finding, with the precheck flow and the request's
   `ra_precheck:<revision id>` reference; asking again (the duplicate-submit path) queues nothing new.
3. A revision of a decided bundle queues its prechecks the same way, under its own revision reference.
4. Nothing is queued when AI review is off for the finding.
5. The job carries the requester's identity and the justification as the note, and the minute worker runs it with
   exactly those; the provider is never called.
"""

import unittest
from datetime import date
from unittest.mock import MagicMock, patch

from app import create_app
from models import db, User
from models.dashboard import AIReview, AIReviewJob
from models.native import (
    NativeAppUser,
    NativeEnvironment,
    NativeFinding,
    NativeProduct,
    NativeProject,
    NativeScanTool,
    NativeTest,
)
from services import ai_review_service, risk_approval_service
from services.migration_service import run_migrations
from tests import pg_support

PROOF = 'Compensating control limits the exposure'
FLOW = ai_review_service.RA_PRECHECK_FLOW


class RaPrecheckQueueTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            run_migrations(cls.app)

            requester = User(id='req_user', name='Requester Admin', email='requester@example.com')
            requester.role = 'admin'
            approver = User(id='appr_user', name='Approver Admin', email='approver@example.com')
            approver.role = 'admin'
            db.session.add_all([requester, approver])
            db.session.flush()
            for u in (requester, approver):
                db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name='', username=u.id))
            db.session.flush()

            product = NativeProduct(name='Portfolio-RAQ')
            db.session.add(product)
            db.session.flush()
            project = NativeProject(name='project-raq', prod_type_id=product.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='Production', product_id=project.id)
            db.session.add(env)
            db.session.flush()
            tool = NativeScanTool(name='Semgrep-RAQ')
            db.session.add(tool)
            db.session.flush()
            test = NativeTest(title='SAST', environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.commit()
            cls.test_id = test.id
            db.session.remove()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.requester = db.session.get(User, 'req_user')
        self.approver = db.session.get(User, 'appr_user')
        self.dojo = self.app.config['DOJO_SERVICE']

    def tearDown(self):
        db.session.rollback()
        try:
            from sqlalchemy import text
            for table in ('n_note', 'n_finding_lifecycle_event', 'n_finding_observation',
                          'n_risk_acceptance_finding', 'n_risk_acceptance_revision', 'n_risk_acceptance',
                          'ai_review_job', 'ai_review', 'n_review_case', 'audit_log'):
                try:
                    with db.session.begin_nested():
                        db.session.execute(text(f'DELETE FROM {table}'))
                except Exception:
                    pass
            with db.session.begin_nested():
                db.session.execute(text('DELETE FROM n_finding'))
            db.session.commit()
        except Exception:
            db.session.rollback()
        finally:
            db.session.remove()
        self.ctx.pop()

    # -- helpers ----------------------------------------------------------------------------------------------

    def _finding(self, title='SQL injection'):
        f = NativeFinding(title=title, severity='High', active=True, mitigated=None, false_p=False, duplicate=False,
                          out_of_scope=False, risk_accepted=False, file_path='app.py', line=3,
                          test_id=self.test_id, date=date.today())
        db.session.add(f)
        db.session.flush()
        return f

    def _findings(self, count):
        found = [self._finding(f'finding {i}') for i in range(count)]
        db.session.commit()
        return [f.id for f in found]

    def _request(self, finding_ids, proof=PROOF):
        ra, skipped = risk_approval_service.create_pending_request(
            db.session, self.requester, self.dojo, finding_ids, name='RA precheck queue', proof=proof)
        self.assertIsNotNone(ra)
        self.assertEqual(skipped, [])
        return ra

    def _jobs(self, flow=FLOW):
        db.session.expire_all()
        return db.session.query(AIReviewJob).filter_by(flow=flow).all()

    @staticmethod
    def _gate(allowed=True):
        return patch('services.ai_review_service.should_trigger_ai_review', return_value=allowed)

    # -- 1. a large request is a queue, not a thread per finding ------------------------------------------------

    def test_a_large_request_queues_jobs_and_starts_no_thread(self):
        ids = self._findings(60)
        fake_threading = MagicMock()
        with self._gate(), patch('services.ai_review_service._dispatch_job') as dispatched, \
                patch('services.ai_review_service.threading', fake_threading):
            self._request(ids)
        dispatched.assert_not_called()
        fake_threading.Thread.assert_not_called()
        jobs = self._jobs()
        self.assertEqual(sorted(j.finding_id for j in jobs), sorted(ids))
        self.assertEqual(db.session.query(AIReview).filter_by(status_type=FLOW, verdict='pending').count(), 60)
        self.assertTrue(all(j.status == 'queued' for j in jobs))

    # -- 2. one job per finding --------------------------------------------------------------------------------

    def test_a_request_queues_one_job_per_finding_and_a_repeat_adds_none(self):
        ids = self._findings(3)
        with self._gate(), patch('services.ai_review_service._dispatch_job') as dispatched:
            ra = self._request(ids)
            revision = risk_approval_service.latest_pending_revision(db.session, ra.id)
            self._request(ids)  # a double-submitted form returns the pending request and re-dispatches
        dispatched.assert_not_called()
        jobs = self._jobs()
        self.assertEqual(sorted(j.finding_id for j in jobs), sorted(ids))
        self.assertEqual({j.decision_ref for j in jobs}, {f'ra_precheck:{revision.id}'})
        self.assertEqual(db.session.query(AIReview).filter_by(status_type=FLOW).count(), 3)

    def test_a_single_finding_request_queues_one_job(self):
        ids = self._findings(1)
        with self._gate(), patch('services.ai_review_service._dispatch_job') as dispatched:
            self._request(ids)
        dispatched.assert_not_called()
        jobs = self._jobs()
        self.assertEqual([j.finding_id for j in jobs], ids)

    # -- 3. a revision --------------------------------------------------------------------------------------------

    def test_a_revision_queues_its_prechecks_under_its_own_reference(self):
        first, second = self._findings(2)
        with self._gate(), patch('services.ai_review_service._dispatch_job') as dispatched:
            ra = self._request([first])
            approved = risk_approval_service.approve_request(
                db.session, ra.id, self.approver, self.dojo, app=self.app)
            self.assertTrue(approved[0], approved)
            # approval starts its own `risk_accepted` review (a decision, not a precheck): not under test here
            dispatched.reset_mock()
            db.session.expire_all()
            ra = db.session.get(type(ra), ra.id)
            revision, _skipped, message = risk_approval_service.propose_revision(
                db.session, ra, self.requester, self.dojo, add_finding_ids=[second])
            self.assertIsNotNone(revision, message)
        dispatched.assert_not_called()
        refs = {(j.finding_id, j.decision_ref) for j in self._jobs()}
        self.assertIn((second, f'ra_precheck:{revision.id}'), refs)
        self.assertIn((first, f'ra_precheck:{revision.id}'), refs)

    # -- 4. off means nothing ---------------------------------------------------------------------------------------

    def test_nothing_is_queued_when_ai_review_is_off(self):
        ids = self._findings(3)
        with self._gate(False), patch('services.ai_review_service._dispatch_job') as dispatched:
            self._request(ids)
        dispatched.assert_not_called()
        self.assertEqual(self._jobs(), [])
        self.assertEqual(db.session.query(AIReview).filter_by(status_type=FLOW).count(), 0)

    # -- 5. identity and note, and the worker ---------------------------------------------------------------------

    def test_the_job_carries_the_requester_and_note_and_the_worker_runs_it(self):
        a, b = self._findings(2)
        with self._gate(), patch('services.ai_review_service._dispatch_job'):
            self._request([a, b])
        jobs = self._jobs()
        self.assertEqual(len(jobs), 2)
        for job in jobs:
            self.assertEqual(job.flow, FLOW)
            self.assertEqual(job.user_email, 'requester@example.com')
            self.assertEqual(job.user_name, 'Requester Admin')
            self.assertEqual(job.user_note, PROOF)
            self.assertFalse(job.is_sec_admin)
        seen = {}

        def fake_review(app, finding_id, status_type, user_email, user_name, user_note, is_sec_admin, **kwargs):
            seen[finding_id] = (status_type, user_email, user_name, user_note, is_sec_admin)
            return 'confirmed'

        with patch('services.ai_review_service._perform_review', side_effect=fake_review), \
                patch('services.ai_review_service._call_llm') as llm:
            stats = ai_review_service.process_ai_review_jobs(self.app)
        llm.assert_not_called()
        self.assertEqual(stats['claimed'], 2)
        expected = (FLOW, 'requester@example.com', 'Requester Admin', PROOF, False)
        self.assertEqual(seen, {a: expected, b: expected})


if __name__ == '__main__':
    unittest.main()
