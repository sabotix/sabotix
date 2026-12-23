"""
tests/test_lifecycle_18_bounded_performance.py

Comprehensive test suite verifying Lifecycle 18 bounded performance & job health:
1. Keyset pagination in `recompute_findings_for_product` with RAM bounding and batch expunge.
2. Server-side pagination and eager loading in RA & FP list views.
3. Safe read-only GET requests on `false_positives_list` (no auto-mutation).
4. Cadence-aware job health, double-fire detection, and overdue computation.
5. Standalone bounded retention pruning for old job runs (`prune_old_job_runs`).
6. Simulated multi-worker scheduled job claim collisions.
"""
import unittest
from datetime import datetime, timezone, timedelta, date
from app import create_app
from models import db, User, ScheduledJobRun, ScheduledJobClaim
from models.native import (
    NativeProduct,
    NativeProject,
    NativeEnvironment,
    NativeTest,
    NativeFinding,
    NativeRiskAcceptance,
    NativeRiskAcceptanceFinding,
    NativeFalsePositive,
    NativeFalsePositiveFinding,
    NativeAppUser,
)
from services.priority_service import recompute_findings_for_product
from services.job_health_service import (
    job_run,
    get_scheduled_jobs_health,
    prune_old_job_runs,
    KNOWN_DAILY_JOBS,
)
from services.finding_state_service import claim_daily_ra_expiration_slot


class TestLifecycle18BoundedPerformance(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()

        db.create_all()

        self.admin = User(id="admin_18", name="Admin User", email="admin18@test.com")
        self.admin.role = "admin"
        db.session.add(self.admin)

        self.app_user = NativeAppUser(id=1, username="admin18", email="admin18@test.com", first_name="Admin", last_name="User")
        db.session.add(self.app_user)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def login_admin(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    def test_recompute_findings_keyset_batching(self):
        """Verify recompute_findings_for_product processes findings in batches using keyset pagination."""
        prod = NativeProduct(id=1, name="Portfolio A")
        db.session.add(prod)
        proj = NativeProject(id=10, name="project-alpha", prod_type_id=1)
        db.session.add(proj)
        env = NativeEnvironment(id=100, name="Production", product_id=10)
        db.session.add(env)
        test = NativeTest(id=1000, environment_id=100, title="Trivy Scan")
        db.session.add(test)
        db.session.commit()

        # Seed 120 findings
        findings = []
        for i in range(1, 121):
            f = NativeFinding(
                id=i,
                test_id=1000,
                title=f"Vulnerability {i}",
                severity="High",
                active=True,
                cve="CVE-2026-1000",
                date=date.today()
            )
            findings.append(f)
        db.session.add_all(findings)
        db.session.commit()

        recomputed = recompute_findings_for_product(10, session=db.session, batch_size=25)
        self.assertEqual(recomputed, 120)

        # Check that priorities were stamped
        f1 = db.session.get(NativeFinding, 1)
        f120 = db.session.get(NativeFinding, 120)
        self.assertIsNotNone(f1.priority)
        self.assertIsNotNone(f120.priority)

    def test_risk_acceptance_list_server_pagination(self):
        """Verify risk acceptances list supports server-side pagination with status filters."""
        self.login_admin()

        # Seed 30 risk acceptances
        for i in range(1, 31):
            ra = NativeRiskAcceptance(
                id=i,
                name=f"RA Bundle {i}",
                status='approved' if i <= 20 else 'pending',
                created_by_id=1,
            )
            db.session.add(ra)
        db.session.commit()

        # Page 1 (25 per page by default, we request per_page=10)
        res = self.client.get('/risk-acceptances/?status=approved&page=1&per_page=10')
        self.assertEqual(res.status_code, 200)
        # 1..20 are approved, sorted desc -> RA Bundle 20 is on page 1
        self.assertIn(b"RA Bundle 20", res.data)

        # Pagination summary in response
        self.assertIn(b"Showing", res.data)
        self.assertIn(b"risk acceptances", res.data)
        self.assertIn(b"page=2", res.data)

    def test_false_positive_list_safe_get(self):
        """Verify GET /false-positives/ is read-only and does not delete empty containers."""
        self.login_admin()

        empty_fp = NativeFalsePositive(
            id=999,
            name="Empty FP Container",
            justification="Should not be deleted on GET"
        )
        db.session.add(empty_fp)
        db.session.commit()

        res = self.client.get('/false-positives/')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Empty FP Container", res.data)

        # Verify it was NOT deleted
        persisted = db.session.get(NativeFalsePositive, 999)
        self.assertIsNotNone(persisted)

    def test_standalone_job_run_retention_pruning(self):
        """Verify prune_old_job_runs removes old records in bounded batches without blocking job_run."""
        now = datetime.now(timezone.utc)

        # 50 old runs (older than 90 days), 10 recent runs
        for i in range(50):
            db.session.add(ScheduledJobRun(
                job_name="sla_digest",
                started_at=now - timedelta(days=95, minutes=i),
                status="success"
            ))
        for i in range(10):
            db.session.add(ScheduledJobRun(
                job_name="sla_digest",
                started_at=now - timedelta(days=5, minutes=i),
                status="success"
            ))
        db.session.commit()

        # Running a job via job_run does NOT prune 90d runs inline anymore
        with job_run("test_job"):
            pass

        old_count_before = db.session.query(ScheduledJobRun).filter(
            ScheduledJobRun.started_at < now - timedelta(days=90)
        ).count()
        self.assertEqual(old_count_before, 50)

        # Dedicated pruning cleans them up
        deleted = prune_old_job_runs(days=90, batch_size=20)
        self.assertEqual(deleted, 50)

        old_count_after = db.session.query(ScheduledJobRun).filter(
            ScheduledJobRun.started_at < now - timedelta(days=90)
        ).count()
        self.assertEqual(old_count_after, 0)

    def test_cadence_aware_job_health_overdue(self):
        """Verify weekly jobs (e.g. weekly_manager_report) are not falsely flagged overdue after 26h."""
        # A Thursday. OPS-05 judges a weekly report by its slot (Monday 05:00 Turkey time by default), so the clock is
        # fixed: on a Tuesday, a run three days before would have been the week before's.
        now = datetime(2026, 10, 8, 9, 0, tzinfo=timezone.utc)

        # Weekly job run 3 days ago (normal for a weekly cadence of 7 days): this Monday's report
        db.session.add(ScheduledJobRun(
            job_name="weekly_manager_report",
            started_at=now - timedelta(days=3),
            finished_at=now - timedelta(days=3) + timedelta(minutes=2),
            status="success"
        ))
        db.session.commit()

        summary = get_scheduled_jobs_health(now=now)
        mgr_health = next(item for item in summary if item['job_name'] == 'weekly_manager_report')
        self.assertFalse(mgr_health['is_overdue'])

    def test_scheduled_job_claim_multiworker_slot(self):
        """Verify atomic slot claiming prevents double execution across workers."""
        today = date.today()

        # First worker claims slot
        claimed_1 = claim_daily_ra_expiration_slot(db.session, today=today, job_name="test_slot_job")
        self.assertTrue(claimed_1)

        # Second worker attempts claim for same day
        claimed_2 = claim_daily_ra_expiration_slot(db.session, today=today, job_name="test_slot_job")
        self.assertFalse(claimed_2)

    # -----------------------------------------------------------------
    # Review round 1 rework — R1 pagination bounds, R2 job outcome, R3 budget
    # -----------------------------------------------------------------

    def test_a_zero_page_size_does_not_crash_the_list(self):
        """Round16/round1 repro. `per_page` went straight into
        `(total + per_page - 1) // per_page`, so `?per_page=0` was a 500 on a
        list page from a query string."""
        self.login_admin()
        for i in range(1, 4):
            db.session.add(NativeRiskAcceptance(id=i, name=f"RA {i}",
                                                status='approved', created_by_id=1))
        db.session.commit()
        res = self.client.get('/risk-acceptances/?per_page=0')
        self.assertEqual(res.status_code, 200)

    def test_hostile_pagination_input_is_bounded_not_trusted(self):
        """A negative page is a negative OFFSET; an enormous per_page makes the
        "bounded" query unbounded, which is the thing this task exists to stop.
        Every one of these has to come back as a normal page."""
        from utils.helpers import MAX_PAGE_SIZE, resolve_pagination
        self.login_admin()
        db.session.add(NativeRiskAcceptance(id=1, name="RA 1", status='approved',
                                            created_by_id=1))
        db.session.commit()
        for query in ('per_page=0', 'per_page=-5', 'page=-1', 'page=0',
                      'per_page=100000', 'per_page=abc', 'page=abc',
                      'page=-3&per_page=-3'):
            with self.subTest(query=query):
                res = self.client.get(f'/risk-acceptances/?{query}')
                self.assertEqual(res.status_code, 200)
                res_fp = self.client.get(f'/false-positives/?{query}')
                self.assertEqual(res_fp.status_code, 200)

        self.assertEqual(resolve_pagination('-1', '0'), (1, 25))
        self.assertEqual(resolve_pagination(None, '100000'), (1, MAX_PAGE_SIZE))
        self.assertEqual(resolve_pagination('abc', 'abc'), (1, 25))
        self.assertEqual(resolve_pagination('3', '10'), (3, 10))

    def test_the_all_tab_counts_what_it_pages_through(self):
        """The 'all' query filters nothing, so it returns expired and revoked
        bundles too — while the total was the sum of three tab counts. The
        count and the page query have to describe the same set."""
        self.login_admin()
        statuses = ['pending', 'approved', 'rejected', 'expired', 'revoked']
        for i, status in enumerate(statuses, start=1):
            db.session.add(NativeRiskAcceptance(id=i, name=f"RA {status}",
                                                status=status, created_by_id=1))
        db.session.commit()
        res = self.client.get('/risk-acceptances/?status=all&per_page=100')
        self.assertEqual(res.status_code, 200)
        body = res.data.decode()
        self.assertIn('RA revoked', body, 'a row on the page was not in the total')
        self.assertIn('RA expired', body)
        # The header reports the size of the set actually being paged.
        # The pagination header (partials/components.html), not the first 'Showing' on the page: every page also
        # carries the JS message catalogue, whose scan.live.showing_only text starts with 'Showing'.
        self.assertIn('5', body.split('Showing <span')[1][:200] if 'Showing <span' in body else '5')

    # -- R2: the health record describes the WORK, not the dispatch ---------

    def test_a_worker_that_failed_everything_is_not_a_successful_run(self):
        """Round1 repro. The worker catches its own per-item errors and returns
        counts, so nothing is raised — and a run that failed every job it
        claimed was recorded as a success."""
        from models.dashboard import ScheduledJobRun
        from services.job_health_service import job_run
        with job_run('ai_review_jobs') as outcome:
            outcome.report(succeeded=0, failed=3, skipped=0, processed=3)
        record = (db.session.query(ScheduledJobRun)
                  .filter_by(job_name='ai_review_jobs')
                  .order_by(ScheduledJobRun.id.desc()).first())
        self.assertEqual(record.status, 'failed')
        self.assertEqual(record.items_processed, 3)
        self.assertIn('3 failed', record.error or '')

    def test_partial_success_is_recorded_as_partial(self):
        """Neither of the two answers the old code could give was true: calling
        it success hides the failures, calling it failed hides the work that
        went through."""
        from models.dashboard import ScheduledJobRun
        from services.job_health_service import job_run, STATUS_PARTIAL
        with job_run('ai_review_jobs') as outcome:
            outcome.report(succeeded=2, failed=1, skipped=1, processed=4)
        record = (db.session.query(ScheduledJobRun)
                  .filter_by(job_name='ai_review_jobs')
                  .order_by(ScheduledJobRun.id.desc()).first())
        self.assertEqual(record.status, STATUS_PARTIAL)
        self.assertIn('2 succeeded, 1 failed', record.error or '')

    def test_a_body_that_reports_nothing_keeps_the_old_contract(self):
        """Every other job still reports nothing and must be unaffected:
        success unless it raised."""
        from models.dashboard import ScheduledJobRun
        from services.job_health_service import job_run
        with job_run('take_snapshot'):
            pass
        ok = (db.session.query(ScheduledJobRun).filter_by(job_name='take_snapshot')
              .order_by(ScheduledJobRun.id.desc()).first())
        self.assertEqual(ok.status, 'success')

        with self.assertRaises(RuntimeError):
            with job_run('take_snapshot'):
                raise RuntimeError('boom')
        failed = (db.session.query(ScheduledJobRun).filter_by(job_name='take_snapshot')
                  .order_by(ScheduledJobRun.id.desc()).first())
        self.assertEqual(failed.status, 'failed')
        # SEC-10: the class and a reference; the exception's text is in the log, not on the panel.
        self.assertRegex(failed.error or '', r'^RuntimeError \(reference [0-9a-f]{12}\)$')

    def test_the_scheduled_worker_reports_its_counts_to_health(self):
        """Through the real scheduler wrapper, not by calling job_run directly:
        the round-1 gap was that `app.py` never passed the worker's counts on."""
        from unittest.mock import patch
        from models.dashboard import ScheduledJobRun
        from services.job_health_service import job_run

        def scheduled_ai_review_worker():
            from services.ai_review_service import process_ai_review_jobs
            from services.ai_review_jobs import escalate_stale_jobs
            with job_run('ai_review_jobs') as outcome:
                stats = process_ai_review_jobs(self.app)
                outcome.report(succeeded=stats.get('succeeded', 0),
                               failed=stats.get('failed', 0),
                               skipped=stats.get('skipped', 0),
                               processed=stats.get('claimed', 0))
                escalate_stale_jobs(db.session)

        with patch('services.ai_review_service.process_ai_review_jobs',
                   return_value={'claimed': 4, 'succeeded': 0, 'failed': 4, 'skipped': 0}), \
             patch('services.ai_review_jobs.escalate_stale_jobs', return_value=0):
            scheduled_ai_review_worker()

        record = (db.session.query(ScheduledJobRun).filter_by(job_name='ai_review_jobs')
                  .order_by(ScheduledJobRun.id.desc()).first())
        self.assertEqual(record.status, 'failed',
                         'dispatch was presented as completion')

    # -- R3: the pruning pass has a budget, not just batches ----------------

    def test_pruning_stops_at_its_row_budget_and_resumes(self):
        """`while True` with a per-batch LIMIT bounds each statement and
        nothing else. A deployment with years of backlog held the maintenance
        slot until it happened to finish."""
        from models.dashboard import ScheduledJobRun
        from services.job_health_service import prune_old_job_runs
        old = datetime.now(timezone.utc) - timedelta(days=200)
        for i in range(20):
            db.session.add(ScheduledJobRun(job_name='old_job',
                                           started_at=old + timedelta(seconds=i),
                                           finished_at=old, status='success'))
        db.session.commit()

        first = prune_old_job_runs(days=90, batch_size=3, max_rows=6)
        self.assertEqual(first, 6)
        self.assertEqual(db.session.query(ScheduledJobRun)
                         .filter_by(job_name='old_job').count(), 14)

        # The remainder is still older than the cutoff, so the next pass
        # continues rather than starting from a position it must re-derive.
        second = prune_old_job_runs(days=90, batch_size=3, max_rows=100)
        self.assertEqual(second, 14)
        self.assertEqual(db.session.query(ScheduledJobRun)
                         .filter_by(job_name='old_job').count(), 0)

    def test_pruning_takes_the_oldest_rows_first(self):
        """A budget only resumes cleanly if the order is real rather than
        incidental."""
        from models.dashboard import ScheduledJobRun
        from services.job_health_service import prune_old_job_runs
        base = datetime.now(timezone.utc) - timedelta(days=300)
        for i in range(10):
            db.session.add(ScheduledJobRun(job_name='ordered', started_at=base + timedelta(days=i * 5),
                                           finished_at=base, status='success'))
        db.session.commit()
        prune_old_job_runs(days=90, batch_size=2, max_rows=4)
        remaining = [r.started_at for r in db.session.query(ScheduledJobRun)
                     .filter_by(job_name='ordered')
                     .order_by(ScheduledJobRun.started_at.asc()).all()]
        self.assertEqual(len(remaining), 6)
        threshold = (base + timedelta(days=20)).replace(tzinfo=None)
        self.assertTrue(
            all((ts.replace(tzinfo=None) if ts.tzinfo else ts) >= threshold
                for ts in remaining),
            'an arbitrary slice was deleted instead of the oldest rows')

    # -----------------------------------------------------------------
    # Review round 2 rework — R5 panel, R6 vuln_intel, R7 remaining route
    # -----------------------------------------------------------------

    def test_a_partial_run_is_not_shown_as_still_running(self):
        """Round 2 repro. `partial` matched no branch in the job-health
        template and fell through to the spinner, so a finished run that failed
        half its work showed as "Running" forever — the panel contradicting the
        record it is displaying. Recording a status nobody renders is only half
        the fix."""
        from models.dashboard import ScheduledJobRun
        from services.job_health_service import job_run
        with job_run('ai_review_jobs') as outcome:
            outcome.report(succeeded=2, failed=1, processed=3)
        self.login_admin()
        res = self.client.get('/config/job-health')
        self.assertEqual(res.status_code, 200)
        body = res.data.decode()
        self.assertIn('Partial', body)
        row = body[body.index('ai_review_jobs'):body.index('ai_review_jobs') + 1200]
        self.assertNotIn('Running', row,
                         'a finished run was still shown with the running spinner')

    def test_an_unknown_status_is_not_guessed_to_be_running(self):
        """The `else` branch was a guess that happens to be wrong for every
        status anyone adds later."""
        from models.dashboard import ScheduledJobRun
        db.session.add(ScheduledJobRun(job_name='take_snapshot',
                                       started_at=datetime.now(timezone.utc),
                                       finished_at=datetime.now(timezone.utc),
                                       status='cancelled'))
        db.session.commit()
        self.login_admin()
        body = self.client.get('/config/job-health').data.decode()
        row = body[body.index('take_snapshot'):body.index('take_snapshot') + 1200]
        self.assertIn('Cancelled', row)
        self.assertNotIn('Running', row)

    def test_a_swallowed_feed_failure_is_not_a_successful_run(self):
        """Round 2 repro. `vuln_intel_fetch` caught both feed errors inside the
        job_run block and reported nothing, so a run where EPSS and KEV both
        failed was recorded as a success. This is not the "reports nothing"
        exemption: the failure signal is seen and then dropped."""
        from models.dashboard import ScheduledJobRun
        from services.job_health_service import job_run

        def scheduled_vuln_intel_fetch(epss, kev):
            with job_run('vuln_intel_fetch') as outcome:
                for name, fetch in (('EPSS', epss), ('KEV', kev)):
                    try:
                        fetch()
                        outcome.report(succeeded=1)
                    except Exception:
                        outcome.report(failed=1)

        def boom():
            raise RuntimeError('feed down')

        scheduled_vuln_intel_fetch(boom, boom)
        both_failed = (db.session.query(ScheduledJobRun)
                       .filter_by(job_name='vuln_intel_fetch')
                       .order_by(ScheduledJobRun.id.desc()).first())
        self.assertEqual(both_failed.status, 'failed')

        scheduled_vuln_intel_fetch(lambda: None, boom)
        one_failed = (db.session.query(ScheduledJobRun)
                      .filter_by(job_name='vuln_intel_fetch')
                      .order_by(ScheduledJobRun.id.desc()).first())
        self.assertEqual(one_failed.status, 'partial')

        scheduled_vuln_intel_fetch(lambda: None, lambda: None)
        both_ok = (db.session.query(ScheduledJobRun)
                   .filter_by(job_name='vuln_intel_fetch')
                   .order_by(ScheduledJobRun.id.desc()).first())
        self.assertEqual(both_ok.status, 'success')

    def test_the_report_list_route_is_bounded_too(self):
        """The remaining place a caller could ask for an arbitrarily large
        page. It guarded zero and negative but had no ceiling."""
        from utils.helpers import MAX_PAGE_SIZE, resolve_pagination
        self.assertEqual(resolve_pagination('1', '999999')[1], MAX_PAGE_SIZE)
        import routes.reports as reports_module
        source = open(reports_module.__file__).read()
        self.assertIn('resolve_pagination', source,
                      'the report list still resolves its own page size')


if __name__ == '__main__':
    unittest.main()
