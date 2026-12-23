"""
tests/test_ai_review_bulk_01.py — AI-BULK-01: a bulk false-positive decision goes through AI review for the findings
the AI's earlier view does not back.

Verifies:
1. A bulk false positive queues an AI review (flow `false_p`) for exactly the findings whose latest AI review (flows
   AUTO_TRIAGE and false_p) has no assessment of `false_positive` / `uphold_false_positive`, or that have none, and
   leaves the agreeing ones alone; the queued job carries the bulk justification and the analyst's identity.
2. The latest row decides (an older contradiction under a newer agreement agrees, and the other way round); a row of
   a risk-acceptance flow is not a view on false positives.
3. The queue is the single path's durable queue, not a thread per finding: nothing is dispatched, the scheduled worker
   claims the jobs and runs them with the analyst's note.
4. With AI review off, nothing is queued and no line is shown; a bulk of agreeing findings queues nothing.
5. The person is told how many went to review (ngettext), and nothing is said for zero.
6. Risk acceptance: the bulk request reviews every finding through the existing RA precheck whatever the AI said, so
   this change leaves it alone.
"""

import json
import unittest
from datetime import date, datetime, timedelta, timezone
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
    NativeProjectMember,
    NativeScanTool,
    NativeTest,
)
from services import ai_review_service
from services.migration_service import run_migrations
from tests import pg_support

NOTE = 'Scanner matched the wrong component'


class AiReviewBulk01Test(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            run_migrations(cls.app)

            dev = User(id="dev_user", name="Developer User", email="dev@example.com")
            dev.role = "user"
            admin = User(id="sec_user", name="Security Admin", email="sec@example.com")
            admin.role = "sec_admin"
            db.session.add_all([dev, admin])
            db.session.flush()
            for u in (dev, admin):
                db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username=u.id))
            db.session.flush()

            product = NativeProduct(name="Portfolio-AIBULK01")
            db.session.add(product)
            db.session.flush()
            project = NativeProject(name="project-aibulk01", prod_type_id=product.id)
            db.session.add(project)
            db.session.flush()
            db.session.add(NativeProjectMember(product_id=project.id, user_id="dev_user", access_level="developer"))
            env = NativeEnvironment(name="Production", product_id=project.id)
            db.session.add(env)
            db.session.flush()
            tool = NativeScanTool(name="Semgrep-AIBULK01")
            db.session.add(tool)
            db.session.flush()
            test = NativeTest(title="SAST", environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.commit()
            cls.test_id = test.id
            cls.project_id = project.id
            db.session.remove()

    def setUp(self):
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.base = datetime.now(timezone.utc) - timedelta(days=30)

    def tearDown(self):
        db.session.rollback()
        try:
            from sqlalchemy import text
            for table in ('n_note', 'n_false_positive_finding', 'n_false_positive', 'n_finding_lifecycle_event',
                          'n_finding_observation', 'n_risk_acceptance_finding', 'n_risk_acceptance_revision',
                          'n_risk_acceptance', 'finding_classification', 'issue_link', 'ai_review_job', 'ai_review',
                          'n_finding_advisory_verdict', 'n_review_case', 'audit_log'):
                try:
                    with db.session.begin_nested():
                        db.session.execute(text(f"DELETE FROM {table}"))
                except Exception:
                    pass
            with db.session.begin_nested():
                db.session.execute(text("DELETE FROM n_finding"))
            db.session.commit()
        except Exception:
            db.session.rollback()
        finally:
            db.session.remove()
        self.ctx.pop()

    # -- helpers ----------------------------------------------------------------------------------------------

    def _login(self, user_id):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = user_id
            sess["_fresh"] = True

    def _finding(self, title='SQL injection'):
        f = NativeFinding(title=title, severity='High', active=True, mitigated=None, false_p=False, duplicate=False,
                          out_of_scope=False, risk_accepted=False, file_path='app.py', line=3,
                          test_id=self.test_id, date=date.today())
        db.session.add(f)
        db.session.flush()
        return f

    def _review(self, finding, status_type, assessment, verdict='confirmed', age_days=0):
        db.session.add(AIReview(
            finding_id=finding.id, status_type=status_type, user_email='x@example.com', user_name='X',
            verdict=verdict, assessment=assessment, reasoning='r',
            created_at=self.base + timedelta(days=age_days)))
        db.session.flush()

    def _bulk(self, finding_ids, action='false_p', note=NOTE, user='dev_user'):
        self._login(user)
        return self.client.post('/projects/bulk', data={
            'action': action,
            'finding_ids': json.dumps(list(finding_ids)),
            'note': note,
            'project_id': str(self.project_id),
        }, follow_redirects=True)

    def _jobs(self, flow='false_p'):
        db.session.expire_all()
        return {j.finding_id: j for j in db.session.query(AIReviewJob).filter_by(flow=flow).all()}

    @staticmethod
    def _gate(allowed=True):
        return patch('services.ai_review_service.should_trigger_ai_review', return_value=allowed)

    # -- 1. who is reviewed ---------------------------------------------------------------------------------------

    def test_queues_exactly_the_contradicting_and_missing_ones(self):
        agree_triage = self._finding('agrees by triage')
        self._review(agree_triage, 'AUTO_TRIAGE', 'false_positive', verdict='flagged')
        agree_upheld = self._finding('agrees by an earlier FP review')
        self._review(agree_upheld, 'false_p', 'uphold_false_positive')
        contradicts = self._finding('SQL injection, AI said valid')
        self._review(contradicts, 'AUTO_TRIAGE', 'valid_finding')
        rejected = self._finding('earlier FP rejected by the AI')
        self._review(rejected, 'false_p', 'reject_false_positive', verdict='flagged')
        undecided = self._finding('AI could not decide')
        self._review(undecided, 'AUTO_TRIAGE', 'insufficient_evidence', verdict='needs_review')
        failed = self._finding('latest review failed, no assessment')
        self._review(failed, 'AUTO_TRIAGE', None, verdict='failed')
        never = self._finding('no review at all')
        only_ra = self._finding('only an RA precheck, which is no view on FPs')
        self._review(only_ra, 'risk_accepted_precheck', 'support_risk_acceptance')
        db.session.commit()
        ids = [f.id for f in (agree_triage, agree_upheld, contradicts, rejected, undecided, failed, never, only_ra)]

        with self._gate(), patch('services.ai_review_service._dispatch_job') as dispatched:
            res = self._bulk(ids)

        self.assertEqual(res.status_code, 200)
        db.session.expire_all()
        for fid in ids:
            self.assertTrue(db.session.get(NativeFinding, fid).false_p)
        jobs = self._jobs()
        self.assertEqual(set(jobs), {contradicts.id, rejected.id, undecided.id, failed.id, never.id, only_ra.id})
        for job in jobs.values():
            self.assertEqual(job.user_note, NOTE)
            self.assertEqual(job.user_email, 'dev@example.com')
            self.assertEqual(job.user_name, 'Developer User')
            self.assertFalse(job.is_sec_admin)
            self.assertEqual(job.status, AIReviewJob.STATUS_QUEUED)
            review = db.session.get(AIReview, job.review_id)
            self.assertEqual((review.status_type, review.verdict), ('false_p', 'pending'))
        dispatched.assert_not_called()
        self.assertIn('6 of these findings go to AI review', res.get_data(as_text=True))

    def test_the_latest_review_decides(self):
        agree_now = self._finding('contradicted long ago, agreed since')
        self._review(agree_now, 'AUTO_TRIAGE', 'valid_finding', age_days=0)
        self._review(agree_now, 'AUTO_TRIAGE', 'false_positive', verdict='flagged', age_days=5)
        contradicts_now = self._finding('agreed long ago, contradicted since')
        self._review(contradicts_now, 'AUTO_TRIAGE', 'false_positive', verdict='flagged', age_days=0)
        self._review(contradicts_now, 'AUTO_TRIAGE', 'valid_finding', age_days=5)
        db.session.commit()

        with self._gate(), patch('services.ai_review_service._dispatch_job'):
            res = self._bulk([agree_now.id, contradicts_now.id])

        self.assertEqual(set(self._jobs()), {contradicts_now.id})
        self.assertIn('1 of these findings goes to AI review', res.get_data(as_text=True))

    def test_a_security_admin_decision_is_queued_as_one(self):
        f = self._finding()
        db.session.commit()
        with self._gate(), patch('services.ai_review_service._dispatch_job'):
            self._bulk([f.id], user='sec_user')
        job = self._jobs()[f.id]
        self.assertTrue(job.is_sec_admin)
        self.assertEqual(job.user_email, 'sec@example.com')

    # -- 2. nothing, when there is nothing to do ---------------------------------------------------------------------

    def test_nothing_is_queued_when_ai_review_is_off(self):
        f = self._finding()
        db.session.commit()
        with self._gate(False), patch('services.ai_review_service._dispatch_job') as dispatched:
            res = self._bulk([f.id])
        db.session.expire_all()
        self.assertTrue(db.session.get(NativeFinding, f.id).false_p)
        self.assertEqual(self._jobs(), {})
        self.assertEqual(db.session.query(AIReview).filter_by(finding_id=f.id).count(), 0)
        dispatched.assert_not_called()
        body = res.get_data(as_text=True)
        self.assertIn('Marked 1 finding as a false positive', body)
        self.assertNotIn('go to AI review', body)
        self.assertNotIn('goes to AI review', body)

    def test_agreeing_findings_are_not_reviewed_again_and_no_line_is_shown(self):
        findings = []
        for i in range(3):
            f = self._finding(f'agrees {i}')
            self._review(f, 'AUTO_TRIAGE', 'false_positive', verdict='flagged')
            findings.append(f)
        db.session.commit()
        with self._gate(), patch('services.ai_review_service._dispatch_job') as dispatched:
            res = self._bulk([f.id for f in findings])
        self.assertEqual(self._jobs(), {})
        dispatched.assert_not_called()
        body = res.get_data(as_text=True)
        self.assertIn('Marked 3 findings as false positives', body)
        self.assertNotIn('go to AI review', body)
        self.assertNotIn('goes to AI review', body)

    # -- 3. a large bulk is a queue, not a thread per finding ---------------------------------------------------------

    def test_a_large_bulk_queues_jobs_without_a_thread_per_finding(self):
        findings = [self._finding(f'bulk {i}') for i in range(60)]
        db.session.commit()
        ids = [f.id for f in findings]
        fake_threading = MagicMock()
        with self._gate(), patch('services.ai_review_service._dispatch_job') as dispatched, \
                patch('services.ai_review_service.threading', fake_threading):
            res = self._bulk(ids)
        dispatched.assert_not_called()
        fake_threading.Thread.assert_not_called()
        self.assertEqual(set(self._jobs()), set(ids))
        self.assertIn('60 of these findings go to AI review', res.get_data(as_text=True))

    def test_the_worker_runs_the_queued_reviews_with_the_analysts_note(self):
        a, b = self._finding('one'), self._finding('two')
        db.session.commit()
        with self._gate(), patch('services.ai_review_service._dispatch_job'):
            self._bulk([a.id, b.id])
        seen = {}

        def fake_review(app, finding_id, status_type, user_email, user_name, user_note, is_sec_admin, **kwargs):
            seen[finding_id] = (status_type, user_email, user_name, user_note, is_sec_admin)
            return 'confirmed'

        with patch('services.ai_review_service._perform_review', side_effect=fake_review), \
                patch('services.ai_review_service._call_llm') as llm:
            stats = ai_review_service.process_ai_review_jobs(self.app)
        llm.assert_not_called()
        self.assertEqual(stats['claimed'], 2)
        self.assertEqual(seen, {
            a.id: ('false_p', 'dev@example.com', 'Developer User', NOTE, False),
            b.id: ('false_p', 'dev@example.com', 'Developer User', NOTE, False),
        })

    # -- 4. risk acceptance is left as it is -------------------------------------------------------------------------

    def test_bulk_risk_acceptance_is_reviewed_for_every_finding_by_the_precheck(self):
        agrees = self._finding('AI said false positive')
        self._review(agrees, 'AUTO_TRIAGE', 'false_positive', verdict='flagged')
        never = self._finding('no AI view')
        db.session.commit()
        with self._gate(), patch('services.ai_review_service._dispatch_job'):
            res = self._bulk([agrees.id, never.id], action='risk_accepted', note='Accepted until the next release')
        precheck = self._jobs(ai_review_service.RA_PRECHECK_FLOW)
        self.assertEqual(set(precheck), {agrees.id, never.id})
        self.assertEqual(self._jobs('false_p'), {})
        self.assertNotIn('go to AI review', res.get_data(as_text=True))

    # -- 5. the selection itself -------------------------------------------------------------------------------------

    def test_selection_reads_the_review_before_the_new_one_exists(self):
        agrees, contradicts, never = self._finding('a'), self._finding('b'), self._finding('c')
        self._review(agrees, 'false_p', 'uphold_false_positive')
        self._review(contradicts, 'false_p', 'reject_false_positive', verdict='flagged')
        db.session.commit()
        ids = [agrees.id, contradicts.id, never.id, contradicts.id]
        self.assertEqual(ai_review_service.findings_whose_ai_view_does_not_back_fp(db.session, ids),
                         [contradicts.id, never.id])
        self.assertEqual(ai_review_service.findings_whose_ai_view_does_not_back_fp(db.session, []), [])
        self.assertEqual(ai_review_service.FP_AGREEING_ASSESSMENTS,
                         frozenset({'false_positive', 'uphold_false_positive'}))


if __name__ == '__main__':
    unittest.main()
