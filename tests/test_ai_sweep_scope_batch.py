"""
The AI review catch-up sweep resolves scope for all its candidates in a bounded number of statements.

Production measured about 1,100 single-row `n_finding` loads (and as many `finding_classification` loads) per sweep
tick: the sweep called `finding_ai_scope_allows` once per eligible finding, and a finding that is out of scope (OS
source type, opted-out project) never gets a review row, so it stayed eligible and was re-checked on every tick.

`finding_ids_ai_scope_allowed` is the batch form. It must answer exactly like the single form, load in a bounded number
of statements, and leave what the sweep queues, and the excluded count it logs, as they were.
"""
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support, sql_counter


class AISweepScopeBatchTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('OPENAI_API_KEY', 'fake-key-for-test')
        settings.set('AI_REVIEW_ENABLED', '1')
        self.db.session.commit()

        import services.ai_review_service as _mod
        _mod._sweep_in_progress = False

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ---------------------------------------------------------

    def _hierarchy(self, name, project_ai=None, portfolio_ai=None, env_ai=None):
        from models.native import (NativeProduct, NativeProject, NativeEngagement,
                                   NativeEnvironment, NativeScanTool, NativeTest)
        session = self.db.session
        pt = NativeProduct(name=f"Type for {name}", ai_review_enabled=portfolio_ai)
        session.add(pt); session.flush()
        prod = NativeProject(name=name, prod_type_id=pt.id, ai_review_enabled=project_ai)
        session.add(prod); session.flush()
        eng = NativeEngagement(name=f"Eng for {name}", product_id=prod.id)
        session.add(eng); session.flush()
        env = NativeEnvironment(name="dev", project_id=eng.id, product_id=prod.id, ai_review_enabled=env_ai)
        session.add(env); session.flush()
        tool = NativeScanTool(name=f"SARIF for {name}")
        session.add(tool); session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        session.add(test); session.flush()
        session.commit()
        return test.id

    def _finding(self, test_id, **kw):
        from models.native import NativeFinding
        kw.setdefault('title', 'SQLi')
        kw.setdefault('severity', 'High')
        kw.setdefault('file_path', 'app.py')
        kw.setdefault('line', 10)
        kw.setdefault('active', True)
        kw.setdefault('risk_level', 'medium')
        f = NativeFinding(test_id=test_id, date=date.today(), **kw)
        self.db.session.add(f)
        self.db.session.flush()
        return f.id

    def _classify(self, finding_id, source_type):
        from models.dashboard import FindingClassification
        self.db.session.add(FindingClassification(finding_id=finding_id, source_type=source_type))

    def _normal(self, test_id, count):
        ids = [self._finding(test_id, title=f'ok {i}') for i in range(count)]
        self.db.session.commit()
        return ids

    def _os(self, test_id, count):
        """OS source type through each of the three routes the rule reads."""
        ids = []
        for i in range(count):
            if i % 3 == 0:
                fid = self._finding(test_id, title=f'os stored {i}')
                self._classify(fid, 'os')
            elif i % 3 == 1:
                fid = self._finding(test_id, title=f'os tag {i}', tags=['trivy', 'os-package'],
                                    file_path='ubuntu:22.04', line=None, component_name='libc6')
            else:
                fid = self._finding(test_id, title=f'os auto {i}', file_path='myapp:latest', line=None,
                                    component_name='libc6')
            ids.append(fid)
        self.db.session.commit()
        return ids

    def _sweep(self):
        """One sweep tick; returns the finding ids it queued as durable jobs."""
        from models.dashboard import AIReviewJob
        from services.ai_review_service import run_ai_review_catchup_sweep
        with patch('services.ai_review_service.should_trigger_ai_review', return_value=True), \
             patch('services.ai_review_service.recover_orphaned_pending_reviews'):
            run_ai_review_catchup_sweep(self.app)
        self.db.session.expire_all()
        return {fid for (fid,) in self.db.session.query(AIReviewJob.finding_id)}

    # -- equivalence ------------------------------------------------------

    def test_batch_answers_exactly_like_the_single_form(self):
        from services.ai_review_service import finding_ai_scope_allows, finding_ids_ai_scope_allowed
        from models.native import NativeEnvironment, NativeTest

        open_test = self._hierarchy('Open')
        opted_out_test = self._hierarchy('OptedOut', project_ai=False)
        portfolio_off_test = self._hierarchy('PortfolioOff', portfolio_ai=False)
        env_on_test = self._hierarchy('EnvOn', project_ai=False, env_ai=True)
        env_off_test = self._hierarchy('EnvOff', project_ai=True, env_ai=False)
        broken_test = self._hierarchy('Broken')
        broken_env_id = self.db.session.get(NativeTest, broken_test).environment_id
        self.db.session.query(NativeEnvironment).filter_by(id=broken_env_id).update({'product_id': None})
        self.db.session.commit()

        ids = []
        ids += self._normal(open_test, 3)
        ids += self._os(open_test, 6)
        ids += self._normal(opted_out_test, 2)
        ids += self._normal(portfolio_off_test, 2)
        ids += self._normal(env_on_test, 2)
        ids += self._normal(env_off_test, 2)
        ids += self._normal(broken_test, 2)
        # Licence: by tag, and by a stored classification a person set.
        licence_tag = self._finding(open_test, title='lic tag', tags=['license'])
        licence_row = self._finding(open_test, title='lic row')
        self._classify(licence_row, 'license')
        # A stored 'package' beats an auto classification of 'os'.
        stored_package = self._finding(open_test, title='stored pkg', file_path='myapp:latest', line=None,
                                       component_name='libc6')
        self._classify(stored_package, 'package')
        # Interactive retries: a false positive and a risk acceptance, which are not active.
        fp = self._finding(open_test, title='fp', active=False, false_p=True)
        ra = self._finding(open_test, title='ra', active=False, risk_accepted=True)
        # Dependency findings without a classification row, one of each auto classification result.
        package_auto = self._finding(open_test, title='pkg auto', file_path='requirements.txt', line=None,
                                     component_name='flask')
        self.db.session.commit()
        ids += [licence_tag, licence_row, stored_package, fp, ra, package_auto]
        ids.append(999999)  # a finding that does not exist

        self.db.session.remove()
        expected = {fid for fid in ids if finding_ai_scope_allows(fid)}
        self.db.session.remove()
        actual = finding_ids_ai_scope_allowed(ids)

        self.assertEqual(actual, expected)
        # The mix is real: the rule let some through and kept some out, and the missing finding is not allowed.
        self.assertTrue(expected)
        self.assertLess(len(expected), len(ids))
        self.assertNotIn(999999, actual)
        self.assertIn(stored_package, actual)
        self.assertIn(package_auto, actual)
        self.assertNotIn(licence_tag, actual)
        self.assertNotIn(licence_row, actual)
        self.assertIn(fp, actual)
        self.assertIn(ra, actual)

    def test_chunking_does_not_change_the_answer(self):
        from services import ai_review_service as ai
        test_id = self._hierarchy('Chunked')
        ids = self._normal(test_id, 5) + self._os(test_id, 4)
        self.db.session.remove()
        whole = ai.finding_ids_ai_scope_allowed(ids)
        with patch.object(ai, '_SCOPE_BATCH_CHUNK', 2):
            self.db.session.remove()
            chunked = ai.finding_ids_ai_scope_allowed(ids)
        self.assertEqual(chunked, whole)
        self.assertEqual(len(whole), 5)

    def test_empty_and_none_ids(self):
        from services.ai_review_service import finding_ids_ai_scope_allowed
        self.assertEqual(finding_ids_ai_scope_allowed([]), set())
        self.assertEqual(finding_ids_ai_scope_allowed(None), set())
        self.assertEqual(finding_ids_ai_scope_allowed([None]), set())

    def test_a_loading_failure_is_fail_closed_and_leaves_the_session_usable(self):
        from services import ai_review_service as ai
        test_id = self._hierarchy('Fails')
        ids = self._normal(test_id, 3)
        self.db.session.remove()
        from sqlalchemy.orm import Session
        with patch.object(Session, 'query', side_effect=RuntimeError('database is gone')):
            self.assertEqual(ai.finding_ids_ai_scope_allowed(ids), set())
        self.assertEqual(ai.finding_ids_ai_scope_allowed(ids), set(ids))

    # -- statement count --------------------------------------------------

    def _count(self, fn):
        self.db.session.remove()
        with sql_counter.statements(self.db.engine) as seen:
            result = fn()
        return result, list(seen)

    def test_scope_statements_do_not_grow_with_the_number_of_findings(self):
        from services.ai_review_service import finding_ai_scope_allows, finding_ids_ai_scope_allowed
        out_of_scope_test = self._hierarchy('Out', project_ai=False)
        open_test = self._hierarchy('In')
        small = self._normal(open_test, 30) + self._os(open_test, 12) + self._normal(out_of_scope_test, 12)
        large = small + self._normal(open_test, 60) + self._os(open_test, 30) + self._normal(out_of_scope_test, 30)
        self.assertGreaterEqual(len(small), 50)

        _, old_style = self._count(lambda: {f for f in large if finding_ai_scope_allows(f)})
        small_result, small_seen = self._count(lambda: finding_ids_ai_scope_allowed(small))
        large_result, large_seen = self._count(lambda: finding_ids_ai_scope_allowed(large))

        print(f"\nscope statements: one at a time over {len(large)} findings = {len(old_style)}; "
              f"batch over {len(small)} = {len(small_seen)}, over {len(large)} = {len(large_seen)}")
        self.assertGreaterEqual(len(old_style), len(large), "the single form is the O(N) shape this test replaces")
        self.assertLessEqual(len(large_seen), 12, large_seen)
        self.assertEqual(len(large_seen), len(small_seen), "same number of statements for a larger list")
        self.assertEqual(len(small_result), 30)
        self.assertEqual(len(large_result), 90)

    def test_a_sweep_over_out_of_scope_findings_issues_a_constant_number_of_statements(self):
        out_of_scope_test = self._hierarchy('OutSweep', project_ai=False)
        open_test = self._hierarchy('OutOs')

        self._normal(out_of_scope_test, 30)
        self._os(open_test, 30)
        self._sweep()  # warm-up: whatever the first tick loads once is not what is measured
        _, few = self._count(self._sweep)
        self._normal(out_of_scope_test, 60)
        self._os(open_test, 60)
        _, many = self._count(self._sweep)

        print(f"\nsweep statements: 60 eligible out-of-scope findings = {len(few)}; 180 = {len(many)}")
        self.assertEqual(len(few), len(many), "the sweep's statement count must not depend on the number of findings")
        self.assertLessEqual(len(many), 40, many)

    # -- the sweep --------------------------------------------------------

    def test_the_sweep_queues_the_same_findings_and_logs_the_same_excluded_count(self):
        from services.ai_review_service import finding_ai_scope_allows
        open_test = self._hierarchy('SweepIn')
        opted_out_test = self._hierarchy('SweepOut', project_ai=False)
        wanted = self._normal(open_test, 5)
        os_ids = self._os(open_test, 6)
        out_ids = self._normal(opted_out_test, 4)
        everything = wanted + os_ids + out_ids

        self.db.session.remove()
        expected = {fid for fid in everything if finding_ai_scope_allows(fid)}
        self.assertEqual(expected, set(wanted))
        self.db.session.remove()

        with self.assertLogs('services.ai_review_service', level='INFO') as logs:
            queued = self._sweep()

        self.assertEqual(queued, expected)
        queue_lines = [m for m in logs.output if 'Catch-up sweep queue —' in m]
        self.assertEqual(len(queue_lines), 1, logs.output)
        self.assertIn(f"{len(wanted)} finding(s)", queue_lines[0])
        self.assertIn(f"; {len(os_ids) + len(out_ids)} excluded (OS source type or project opted out)",
                      queue_lines[0])

    def test_the_sweep_with_nothing_in_scope_logs_the_excluded_count(self):
        open_test = self._hierarchy('NothingIn')
        os_ids = self._os(open_test, 6)
        with self.assertLogs('services.ai_review_service', level='INFO') as logs:
            queued = self._sweep()
        self.assertEqual(queued, set())
        self.assertTrue(any(f"{len(os_ids)} finding(s) out of scope" in m for m in logs.output), logs.output)

    def test_the_cheaper_filters_still_come_first(self):
        """A finding with a reviewed verdict, or an open job, is dropped before its scope is looked at."""
        from models.dashboard import AIReview
        from services import ai_review_service as ai
        open_test = self._hierarchy('Cheap')
        fresh = self._finding(open_test, title='fresh')
        reviewed = self._finding(open_test, title='reviewed')
        self.db.session.add(AIReview(
            finding_id=reviewed, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            user_name='AI-Review-Bot', verdict='confirmed', reasoning='done'))
        self.db.session.commit()

        seen_ids = []
        real = ai.finding_ids_ai_scope_allowed

        def spy(ids, session=None):
            seen_ids.extend(ids)
            return real(ids, session=session)

        with patch.object(ai, 'finding_ids_ai_scope_allowed', side_effect=spy):
            queued = self._sweep()
        self.assertEqual(seen_ids, [fresh])
        self.assertEqual(queued, {fresh})

    # -- findings whose job is finished ------------------------------------

    def _failed_review(self, test_id, job_status, *, flow='AUTO_TRIAGE', title='failed', stale_fingerprint=False,
                       decision_ref=None, job_ref=None, verdict='failed', reasoning='The AI model call failed',
                       job_for_another_row=False):
        """A finding whose review failed, with a job in `job_status` for the evidence it has now (or no job).

        `decision_ref` is the row's; the job is keyed on `job_ref` when given, else on the row's. A risk-acceptance
        precheck is asked while the finding is still active."""
        from models.dashboard import AIReview, AIReviewJob
        from models.native import NativeFinding
        from services import ai_review_jobs
        from services.ai_review_service import AI_REVIEW_PROMPT_VERSION, RA_PRECHECK_FLOW
        interactive = flow not in ('AUTO_TRIAGE', RA_PRECHECK_FLOW)
        fid = self._finding(test_id, title=title, active=not interactive, false_p=interactive)
        review = AIReview(finding_id=fid, status_type=flow, user_email='analyst@t.com', user_name='Analyst',
                          verdict=verdict, reasoning=reasoning, decision_ref=decision_ref)
        self.db.session.add(review)
        self.db.session.flush()
        if job_status is not None:
            finding = self.db.session.get(NativeFinding, fid)
            fingerprint = ai_review_jobs.evidence_fingerprint(finding, prompt_version=AI_REVIEW_PROMPT_VERSION)
            if stale_fingerprint:
                fingerprint = ai_review_jobs.evidence_fingerprint(
                    finding, prompt_version='an-older-prompt-version')
            job, _ = ai_review_jobs.enqueue(
                self.db.session, finding_id=fid, flow=flow,
                review_id=review.id + 100000 if job_for_another_row else review.id,
                decision_ref=decision_ref if job_ref is None else job_ref, evidence_fingerprint=fingerprint,
                user_email='analyst@t.com', user_name='Analyst', commit=False)
            job.status = job_status
        self.db.session.commit()
        return fid, review.id

    def _verdict(self, review_id):
        from models.dashboard import AIReview
        self.db.session.expire_all()
        return self.db.session.get(AIReview, review_id).verdict

    def _jobs_of(self, finding_id):
        from models.dashboard import AIReviewJob
        return self.db.session.query(AIReviewJob).filter_by(finding_id=finding_id).count()

    def test_a_dead_letter_and_a_manual_review_job_are_not_requeued_and_a_retryable_one_still_is(self):
        from models.dashboard import AIReviewJob as Job
        test_id = self._hierarchy('Finished')
        dead, dead_review = self._failed_review(test_id, Job.STATUS_DEAD_LETTER, title='dead')
        manual, manual_review = self._failed_review(test_id, Job.STATUS_MANUAL_REVIEW, title='manual')
        succeeded, succeeded_review = self._failed_review(test_id, Job.STATUS_SUCCEEDED, title='succeeded')
        dead_fp, dead_fp_review = self._failed_review(test_id, Job.STATUS_DEAD_LETTER, flow='false_p', title='fp')
        retry, retry_review = self._failed_review(test_id, Job.STATUS_FAILED, title='retryable')
        fresh, fresh_review = self._failed_review(test_id, None, title='no job yet')

        with self.assertLogs('services.ai_review_service', level='INFO') as logs:
            self._sweep()

        for review_id in (dead_review, manual_review, succeeded_review, dead_fp_review):
            self.assertEqual(self._verdict(review_id), 'failed')
        for finding_id in (dead, manual, succeeded, dead_fp):
            self.assertEqual(self._jobs_of(finding_id), 1, 'no second job for a finished question')
        self.assertEqual(self._verdict(retry_review), 'pending')          # as before: the live job runs again
        self.assertEqual(self._jobs_of(retry), 1)
        self.assertEqual(self._verdict(fresh_review), 'pending')
        self.assertEqual(self._jobs_of(fresh), 1)
        queue_lines = [m for m in logs.output if 'Catch-up sweep queue —' in m]
        self.assertEqual(len(queue_lines), 1, logs.output)
        self.assertIn('2 finding(s)', queue_lines[0])
        self.assertIn('; 4 skipped (job finished)', queue_lines[0])
        self.assertEqual(len([m for m in logs.output if 'job finished' in m]), 1, 'one summary, no per-finding line')

    def test_changed_evidence_is_a_new_question_even_with_a_finished_job_on_the_old_one(self):
        from models.dashboard import AIReviewJob as Job
        test_id = self._hierarchy('Changed')
        fid, review_id = self._failed_review(test_id, Job.STATUS_DEAD_LETTER, title='changed',
                                             stale_fingerprint=True)
        self._sweep()
        self.assertEqual(self._verdict(review_id), 'pending')
        self.assertEqual(self._jobs_of(fid), 2)

    def test_the_prefetch_agrees_with_the_loops_own_known_check(self):
        """The set dropped before the loop is exactly the set the loop's `known` check would have skipped."""
        from models.dashboard import AIReviewJob as Job
        from models.native import NativeFinding
        from services import ai_review_jobs
        from services import ai_review_service as ai
        test_id = self._hierarchy('Oracle')
        items, expected = [], set()
        for status in (Job.STATUS_DEAD_LETTER, Job.STATUS_MANUAL_REVIEW, Job.STATUS_SUCCEEDED,
                       Job.STATUS_SUPERSEDED, Job.STATUS_FAILED, Job.STATUS_QUEUED, Job.STATUS_RUNNING, None):
            for flow in ('AUTO_TRIAGE', 'false_p'):
                for stale in (False, True):
                    if status is None and stale:
                        continue
                    fid, review_id = self._failed_review(test_id, status, flow=flow, stale_fingerprint=stale,
                                                         title=f'{status}-{flow}-{stale}')
                    items.append((fid, 'Oracle', flow, 'analyst@t.com', 'Analyst', review_id))
        self.db.session.expire_all()
        for fid, _p, flow, *_rest in items:
            finding = self.db.session.get(NativeFinding, fid)
            fingerprint = ai_review_jobs.evidence_fingerprint(finding, prompt_version=ai.AI_REVIEW_PROMPT_VERSION)
            known = (self.db.session.query(Job.status)
                     .filter_by(finding_id=fid, flow=flow, decision_ref='', evidence_fingerprint=fingerprint)
                     .first())
            if known is not None and known[0] not in ai_review_jobs.live_statuses():
                expected.add(fid)
        self.assertTrue(expected)
        self.assertLess(len(expected), len(items))
        self.db.session.remove()
        self.assertEqual(ai._finished_job_finding_ids(items), expected)
        with patch.object(ai, '_FINISHED_JOB_CHUNK', 3):
            self.db.session.remove()
            self.assertEqual(ai._finished_job_finding_ids(items), expected)

    def test_a_tick_over_finished_jobs_costs_no_per_finding_statement(self):
        from models.dashboard import AIReviewJob as Job
        test_id = self._hierarchy('Cost')
        for index in range(4):
            self._failed_review(test_id, Job.STATUS_DEAD_LETTER, title=f'dead {index}')
            self._failed_review(test_id, Job.STATUS_MANUAL_REVIEW, flow='false_p', title=f'manual {index}')
        self._sweep()  # warm-up
        _, few = self._count(self._sweep)
        for index in range(4, 14):
            self._failed_review(test_id, Job.STATUS_DEAD_LETTER, title=f'dead {index}')
            self._failed_review(test_id, Job.STATUS_MANUAL_REVIEW, flow='false_p', title=f'manual {index}')
        _, many = self._count(self._sweep)

        # The same tick with the prefetch switched off is the old behaviour: the loop skips each finding itself.
        from services import ai_review_service as ai
        with patch.object(ai, '_finished_job_finding_ids', return_value=set()):
            _, old_way = self._count(self._sweep)

        print(f"\nsweep statements over finished jobs: 8 findings = {len(few)}; 28 = {len(many)}; "
              f"28 with the old per-finding skip = {len(old_way)}")
        self.assertEqual(len(few), len(many), few)
        self.assertGreater(len(old_way), len(many) + 28, 'the old shape cost at least one statement per finding')
        single_loads = [q for q in many
                        if 'FROM n_finding' in q and 'n_finding.id = ' in q and 'IN (' not in q]
        self.assertEqual(single_loads, [], 'a finished finding is not loaded one at a time')
        self.assertFalse([q for q in many if 'FROM ai_review_job' in q and 'finding_id = ' in q
                          and 'evidence_fingerprint = ' in q], 'no per-finding job lookup')

    def test_a_tick_with_only_finished_jobs_logs_one_summary_line(self):
        from models.dashboard import AIReviewJob as Job
        test_id = self._hierarchy('OnlyFinished')
        self._failed_review(test_id, Job.STATUS_DEAD_LETTER, title='dead')
        self._failed_review(test_id, Job.STATUS_MANUAL_REVIEW, title='manual')
        with self.assertLogs('services.ai_review_service', level='INFO') as logs:
            self._sweep()
        lines = [m for m in logs.output if 'Catch-up sweep' in m and 'skipped (job finished)' in m]
        self.assertEqual(len(lines), 1, logs.output)
        self.assertIn('2 skipped (job finished)', lines[0])
        self.assertIn('nothing left to queue', lines[0])


    # -- AI-REASK-01-F1: every flow is replayed through the job of the row's own decision -----------------------

    def _job_rows(self, finding_id):
        from models.dashboard import AIReviewJob
        self.db.session.expire_all()
        return [tuple(row) for row in (self.db.session.query(AIReviewJob.decision_ref, AIReviewJob.status)
                                       .filter_by(finding_id=finding_id).order_by(AIReviewJob.id).all())]

    def test_a_failed_ra_precheck_row_is_replayed_through_its_own_revisions_job(self):
        from models.dashboard import AIReviewJob as Job
        from services import ai_review_service as ai
        test_id = self._hierarchy('Precheck')
        flow = ai.RA_PRECHECK_FLOW
        # Job live: a retryable failure waiting out its backoff. The '' key made a second job next to it.
        live, live_review = self._failed_review(test_id, Job.STATUS_FAILED, flow=flow, title='live',
                                                decision_ref='ra_precheck:7')
        # Job dead-lettered: it waits for a person. The '' key ran the question again under a new job.
        dead, dead_review = self._failed_review(test_id, Job.STATUS_DEAD_LETTER, flow=flow, title='dead',
                                                decision_ref='ra_precheck:8')
        # No job yet: the replay's job carries the revision's ref, not ''.
        fresh, fresh_review = self._failed_review(test_id, None, flow=flow, title='fresh',
                                                  decision_ref='ra_precheck:9')
        pending = [(fid, 'Precheck', flow, 'analyst@t.com', 'Analyst', rid)
                   for fid, rid in ((live, live_review), (dead, dead_review), (fresh, fresh_review))]
        self.assertEqual(ai._finished_job_finding_ids(pending), {dead})

        with self.assertLogs('services.ai_review_service', level='INFO') as logs:
            self._sweep()

        self.assertEqual(self._verdict(live_review), 'pending')
        self.assertEqual(self._job_rows(live), [('ra_precheck:7', Job.STATUS_FAILED)],
                         'the live job runs again; no second job for the same question')
        self.assertEqual(self._verdict(dead_review), 'failed')
        self.assertEqual(self._job_rows(dead), [('ra_precheck:8', Job.STATUS_DEAD_LETTER)])
        self.assertEqual(self._verdict(fresh_review), 'pending')
        self.assertEqual(self._job_rows(fresh), [('ra_precheck:9', Job.STATUS_QUEUED)])
        queue_lines = [m for m in logs.output if 'Catch-up sweep queue —' in m]
        self.assertEqual(len(queue_lines), 1, logs.output)
        self.assertIn('2 finding(s)', queue_lines[0])
        self.assertIn('; 1 skipped (job finished)', queue_lines[0])

    def test_a_later_revisions_failed_precheck_is_not_matched_to_an_earlier_revisions_job(self):
        """A '' job an earlier tick made for another revision is not this revision's job."""
        from models.dashboard import AIReviewJob as Job
        from services import ai_review_service as ai
        test_id = self._hierarchy('Revisions')
        fid, review_id = self._failed_review(test_id, Job.STATUS_SUCCEEDED, flow=ai.RA_PRECHECK_FLOW,
                                             title='revision two', decision_ref='ra_precheck:12', job_ref='')
        self._sweep()
        self.assertEqual(self._verdict(review_id), 'pending')
        self.assertEqual(self._job_rows(fid), [('', Job.STATUS_SUCCEEDED), ('ra_precheck:12', Job.STATUS_QUEUED)])

    def test_a_succeeded_job_stopped_before_asking_is_queued_again_for_every_flow(self):
        """The licence limit and the gateway's pause end the run 'skipped' and the job 'succeeded' with nothing asked;
        the sweep queues that same job again. A plain failure on a succeeded job, another row's job and a dead letter
        stay as they are."""
        from models.dashboard import AIReviewJob as Job
        from services import ai_review_service as ai
        test_id = self._hierarchy('Stopped')
        stopped = [
            self._failed_review(test_id, Job.STATUS_SUCCEEDED, title='auto licence',
                                verdict=ai.VERDICT_LICENCE_LIMIT, reasoning=ai.LICENCE_LIMIT_REASON),
            self._failed_review(test_id, Job.STATUS_SUCCEEDED, flow='false_p', title='fp pause',
                                decision_ref='fp:31', reasoning=ai.GATEWAY_PAUSE_REASON),
            self._failed_review(test_id, Job.STATUS_SUCCEEDED, flow=ai.RA_PRECHECK_FLOW, title='precheck licence',
                                decision_ref='ra_precheck:32', verdict=ai.VERDICT_LICENCE_LIMIT,
                                reasoning=ai.LICENCE_LIMIT_REASON),
        ]
        plain = self._failed_review(test_id, Job.STATUS_SUCCEEDED, flow=ai.RA_PRECHECK_FLOW, title='plain',
                                    decision_ref='ra_precheck:33')
        other_row = self._failed_review(test_id, Job.STATUS_SUCCEEDED, title='other row',
                                        verdict=ai.VERDICT_LICENCE_LIMIT, reasoning=ai.LICENCE_LIMIT_REASON,
                                        job_for_another_row=True)
        dead_pause = self._failed_review(test_id, Job.STATUS_DEAD_LETTER, flow='false_p', title='dead pause',
                                         decision_ref='fp:34', reasoning=ai.GATEWAY_PAUSE_REASON)
        flows = {stopped[0][0]: 'AUTO_TRIAGE', stopped[1][0]: 'false_p', stopped[2][0]: ai.RA_PRECHECK_FLOW,
                 plain[0]: ai.RA_PRECHECK_FLOW, other_row[0]: 'AUTO_TRIAGE', dead_pause[0]: 'false_p'}
        pending = [(fid, 'Stopped', flows[fid], 'analyst@t.com', 'Analyst', rid)
                   for fid, rid in stopped + [plain, other_row, dead_pause]]
        self.assertEqual(ai._finished_job_finding_ids(pending), {plain[0], other_row[0], dead_pause[0]})

        self._sweep()

        for fid, review_id in stopped:
            self.assertEqual(self._verdict(review_id), 'pending')
            rows = self._job_rows(fid)
            self.assertEqual(len(rows), 1, 'the same job, not a second one')
            self.assertEqual(rows[0][1], Job.STATUS_QUEUED)
        self.assertEqual(self._verdict(plain[1]), 'failed')
        self.assertEqual(self._job_rows(plain[0]), [('ra_precheck:33', Job.STATUS_SUCCEEDED)])
        self.assertEqual(self._verdict(other_row[1]), ai.VERDICT_LICENCE_LIMIT)
        self.assertEqual(self._job_rows(other_row[0]), [('', Job.STATUS_SUCCEEDED)])
        self.assertEqual(self._verdict(dead_pause[1]), 'failed')
        self.assertEqual(self._job_rows(dead_pause[0]), [('fp:34', Job.STATUS_DEAD_LETTER)])


    # -- an auto-triage run the AI gateway paused ----------------------------------------------------------------

    _REAL_FAILURE = "The AI model call failed or returned an empty response — see server logs for details"

    def _queued_auto_triage(self, test_id, title, *, with_row=True):
        """A dependency finding queued for auto-triage: its 'pending' placeholder and its job, as `_perform_batch_review`
        queues it (`with_row`), or the sweep's own job for a finding with no review row (no row, job review_id None)."""
        from models.dashboard import AIReview
        from models.native import NativeFinding
        from services import ai_review_jobs
        from services.ai_review_service import AI_REVIEW_PROMPT_VERSION
        fid = self._finding(test_id, title=title, file_path='requirements.txt', line=None,
                            component_name='requests', component_version='2.19.0')
        review_id = None
        if with_row:
            row = AIReview(finding_id=fid, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                           user_name='AI-Review-Bot', verdict='pending',
                           reasoning='AI Review is evaluating context...', reverted=False)
            self.db.session.add(row)
            self.db.session.flush()
            review_id = row.id
        finding = self.db.session.get(NativeFinding, fid)
        job, _ = ai_review_jobs.enqueue(
            self.db.session, finding_id=fid, flow='AUTO_TRIAGE', review_id=review_id,
            evidence_fingerprint=ai_review_jobs.evidence_fingerprint(finding, prompt_version=AI_REVIEW_PROMPT_VERSION),
            user_email='system@ai-review', user_name='AI-Review-Bot', prompt_version=AI_REVIEW_PROMPT_VERSION,
            commit=False)
        self.db.session.commit()
        return fid, job.id

    def _run(self, job_id, result):
        """One worker run of the job, with `_call_llm` answering `result`; returns how many times it was asked."""
        from services import ai_review_service as ai
        with patch.object(ai, 'should_trigger_ai_review', return_value=True), \
             patch.object(ai, '_call_llm', return_value=result) as call:
            ai.run_job(self.app, job_id)
        self.db.session.expire_all()
        return call.call_count

    def _auto_rows(self, finding_id):
        from models.dashboard import AIReview
        self.db.session.expire_all()
        return [(row.verdict, row.reasoning) for row in (self.db.session.query(AIReview)
                                                         .filter_by(finding_id=finding_id, status_type='AUTO_TRIAGE')
                                                         .order_by(AIReview.id).all())]

    def _job_status(self, job_id):
        from models.dashboard import AIReviewJob
        self.db.session.expire_all()
        return self.db.session.get(AIReviewJob, job_id).status

    def test_a_paused_auto_triage_run_is_taken_again_once_the_pause_is_over(self):
        """The gateway paused while it was the only provider: the run's row stays, 'failed' with the pause's text, and
        the job is filed as succeeded. Once the pause is over the sweep queues that same job again and its answer lands
        on the same row. Before, the placeholder was deleted and the finding was never triaged."""
        from models.dashboard import AIReviewJob as Job
        from services import ai_review_service as ai
        test_id = self._hierarchy('Paused triage')
        queued = [self._queued_auto_triage(test_id, 'placeholder'),
                  self._queued_auto_triage(test_id, 'no row', with_row=False)]
        paused = ai.LLMReviewResult(None, None, metadata={'ai_gateway_paused': 'limit_reached'})
        for fid, job_id in queued:
            self.assertEqual(self._run(job_id, paused), 1)
            self.assertEqual(self._auto_rows(fid), [('failed', ai.GATEWAY_PAUSE_REASON)])
            self.assertEqual(self._job_status(job_id), Job.STATUS_SUCCEEDED)

        self._sweep()                                    # the pause is over: should_trigger_ai_review() holds

        for fid, job_id in queued:
            self.assertEqual([verdict for verdict, _ in self._auto_rows(fid)], ['pending'])
            self.assertEqual(self._job_status(job_id), Job.STATUS_QUEUED)
            self.assertEqual(self._jobs_of(fid), 1, 'the same job, not a second one')
            answer = ai.LLMReviewResult('confirmed', 'The vulnerable function is reachable.', 'model-x')
            self.assertEqual(self._run(job_id, answer), 1)
            self.assertEqual([verdict for verdict, _ in self._auto_rows(fid)], ['confirmed'])

    def test_a_paused_auto_triage_run_is_not_taken_again_while_the_pause_lasts(self):
        """The outbound check finds only the gateway paused: the row is the pause's, nothing is asked, and the sweep
        (which runs only while `should_trigger_ai_review()` holds) leaves it alone until the pause ends."""
        from models.dashboard import AIReviewJob as Job
        from services import ai_review_service as ai
        test_id = self._hierarchy('Still paused')
        fid, job_id = self._queued_auto_triage(test_id, 'waits')
        with patch.object(ai, 'should_trigger_ai_review', return_value=False), \
             patch.object(ai, '_stopped_by_licence_cap', return_value=False), \
             patch.object(ai, '_waits_for_gateway', return_value=True), \
             patch.object(ai, '_call_llm') as call:
            self.assertEqual(ai.run_job(self.app, job_id), 'skipped')
            self.assertIsNone(ai.run_ai_review_catchup_sweep(self.app))
        self.assertEqual(call.call_count, 0)
        self.assertEqual(self._auto_rows(fid), [('failed', ai.GATEWAY_PAUSE_REASON)])
        self.assertEqual(self._job_rows(fid), [('', Job.STATUS_SUCCEEDED)])

    def test_a_real_auto_triage_failure_is_not_taken_again_by_this_path(self):
        """A row that really failed, on a succeeded job with no row of its own, is not a stop before asking: the sweep
        leaves it (the job's own retry, the retry button and a person decide)."""
        from models.dashboard import AIReview, AIReviewJob as Job
        from services import ai_review_service as ai
        test_id = self._hierarchy('Really failed')
        fid, job_id = self._queued_auto_triage(test_id, 'really failed', with_row=False)
        row = AIReview(finding_id=fid, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                       user_name='AI-Review-Bot', verdict='failed', reasoning=self._REAL_FAILURE, reverted=False)
        self.db.session.add(row)
        self.db.session.get(Job, job_id).status = Job.STATUS_SUCCEEDED
        self.db.session.commit()
        row_id = row.id
        pending = [(fid, 'Really failed', 'AUTO_TRIAGE', 'system@ai-review', 'AI-Review-Bot', row_id)]
        self.assertEqual(ai._finished_job_finding_ids(pending), {fid})

        self._sweep()

        self.assertEqual(self._verdict(row_id), 'failed')
        self.assertEqual(self._job_rows(fid), [('', Job.STATUS_SUCCEEDED)])


if __name__ == '__main__':
    unittest.main()
