"""Integration tests for manual scan and scheduled scan exclusion policy (EXC-03).

Verifies that project exclusion:
1. Filters runnable environments in Scans UI.
2. Rejects scan enqueueing and schedule creation.
3. Skips scheduled scan execution with operator-visible last_error.
4. Rejects dispatch of queued jobs if the project is excluded, transitioning to DEAD_LETTER
   and releasing active slots and credentials without launching Kubernetes jobs.
5. Handles running job callbacks when the project is excluded by rejecting the report
   without creating business findings/imports and transitioning the job to DEAD_LETTER.
6. Preserves idempotent ACK for already-committed receipts while blocking new imports.
7. Correctly reflects exclusion status in scan readiness checks.
"""

import hashlib
import json
from datetime import datetime, timezone
from models import db, SystemSetting
from models.dashboard import User
from models.manual_scan import ManualScanJob, ManualScanTask, ManualScanReport, ScanSchedule
from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeFinding
from services import manual_scan_service as ms
from services import scan_runner_service as runner
from services import scan_schedule_service as schedule_service
from services import manual_scan_callback_service as callback_service
from services.scan_readiness_service import check_readiness
from services.project_policy_service import ProjectPolicyService, ProjectExcludedError
from tests import pg_support
from tests.manual_scan_test_utils import (
    ManualScanTestBase, FakeK8sTransport, TRIVY_REPORT
)


def sha256_hex(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


class TestManualScanExclusion(ManualScanTestBase):
    """Lifecycle tests for manual and scheduled scan exclusion."""

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

        # Create admin user
        self.admin = self.make_user('user-admin', role='admin', email='admin@example.com')

        # Set up Portfolios:
        # - "ActivePortfolio": allowed
        # - "Research and Development": excluded by the EXCLUDED_TYPES setting below (no name is a code default)
        self.active_portfolio = NativeProduct(name='ActivePortfolio')
        self.excluded_portfolio = NativeProduct(name='Research and Development')
        db.session.add_all([self.active_portfolio, self.excluded_portfolio])
        db.session.flush()

        # Projects:
        # - proj_active in ActivePortfolio
        # - proj_excluded in Research and Development
        # - proj_exempt in Research and Development (overridden via INCLUDED_PROJECTS)
        self.proj_active = NativeProject(name='proj-active', prod_type_id=self.active_portfolio.id)
        self.proj_excluded = NativeProject(name='proj-excluded', prod_type_id=self.excluded_portfolio.id)
        self.proj_exempt = NativeProject(name='proj-exempt', prod_type_id=self.excluded_portfolio.id)
        db.session.add_all([self.proj_active, self.proj_excluded, self.proj_exempt])
        db.session.flush()

        # Environments:
        self.env_active = NativeEnvironment(
            name='prod', product_id=self.proj_active.id, status='active',
            source_code_management_uri='https://gitlab.example.com/secops/proj-active'
        )
        self.env_excluded = NativeEnvironment(
            name='prod', product_id=self.proj_excluded.id, status='active',
            source_code_management_uri='https://gitlab.example.com/secops/proj-excluded'
        )
        self.env_exempt = NativeEnvironment(
            name='prod', product_id=self.proj_exempt.id, status='active',
            source_code_management_uri='https://gitlab.example.com/secops/proj-exempt'
        )
        db.session.add_all([self.env_active, self.env_excluded, self.env_exempt])

        # The excluded portfolio is named by the setting, not by the code (DASH-01)
        excluded_setting = db.session.get(SystemSetting, 'EXCLUDED_TYPES')
        if excluded_setting:
            excluded_setting.value = 'Research and Development'
        else:
            db.session.add(SystemSetting(key='EXCLUDED_TYPES', value='Research and Development', is_secret=False))

        # Configure INCLUDED_PROJECTS override for proj-exempt
        setting = db.session.get(SystemSetting, 'INCLUDED_PROJECTS')
        if setting:
            setting.value = 'proj-exempt'
        else:
            db.session.add(SystemSetting(key='INCLUDED_PROJECTS', value='proj-exempt', is_secret=False))
        db.session.commit()

    def tearDown(self):
        db.session.rollback()
        super().tearDown()

    def _token(self, job):
        return self.transport.secret_data(f'mscan-callback-{job.id}-{job.attempt}')['token']

    def test_runnable_environments_filters_excluded_projects(self):
        """Excluded project environments must not appear in UI runnable list, but exempt ones do."""
        from routes.manual_scans import _runnable_environments
        from flask_login import login_user

        with self.app.test_request_context():
            login_user(self.admin)
            runnable = _runnable_environments()
        runnable_project_ids = {item['project_id'] for item in runnable}

        self.assertIn(self.proj_active.id, runnable_project_ids)
        self.assertIn(self.proj_exempt.id, runnable_project_ids)
        self.assertNotIn(self.proj_excluded.id, runnable_project_ids)

    def test_scan_readiness_reports_policy_block(self):
        """check_readiness must report 'blocked' for excluded environment and 'ready' for active."""
        res_excluded = check_readiness(db.session, environment=self.env_excluded)
        policy_checks_exc = [c for c in res_excluded['checks'] if c['key'] == 'project_policy']
        self.assertEqual(len(policy_checks_exc), 1)
        self.assertEqual(policy_checks_exc[0]['status'], 'blocked')
        self.assertIn('excluded by policy', policy_checks_exc[0]['detail'])

        res_active = check_readiness(db.session, environment=self.env_active)
        policy_checks_act = [c for c in res_active['checks'] if c['key'] == 'project_policy']
        self.assertEqual(len(policy_checks_act), 1)
        self.assertEqual(policy_checks_act[0]['status'], 'ready')

    def test_run_scan_post_aborts_403_for_excluded_project(self):
        """UI POST /scans/run aborts 403 when triggering scan for excluded environment."""
        self.login(self.admin.id)
        response = self.client.post('/scans/run', data={
            'environment_id': str(self.env_excluded.id),
            'ref': 'main',
            'scanner': 'Trivy',
        })
        self.assertEqual(response.status_code, 403)

    def test_run_scan_form_redirects_for_excluded_project(self):
        """GET /scans/run for excluded environment redirects to list with flash."""
        self.login(self.admin.id)
        get_response = self.client.get(f'/scans/run?environment_id={self.env_excluded.id}')
        self.assertEqual(get_response.status_code, 302)

    def test_enqueue_manual_scan_raises_project_excluded(self):
        """Direct call to enqueue_manual_scan raises ProjectExcludedError for excluded environment."""
        with self.assertRaises(ProjectExcludedError) as ctx:
            ms.enqueue_manual_scan(
                db.session,
                environment=self.env_excluded,
                scm={'project_path': 'secops/proj-excluded'},
                ref='main',
                commit_sha='a' * 40,
                scanners=['Trivy'],
                requested_by=self.admin,
            )
        self.assertEqual(ctx.exception.code, 'project_excluded')

    def test_schedule_post_and_run_due_schedules_skip_excluded_project(self):
        """Schedule creation rejects excluded project, and run_due_schedules skips due runs."""
        self.login(self.admin.id)
        response = self.client.post('/scans/schedules', data={
            'project_id': str(self.proj_excluded.id),
            'cadence': 'daily',
            'local_time': '02:00',
            'scanners': ['Trivy'],
        }, follow_redirects=True)
        self.assertIn(b'excluded by policy and cannot be scheduled', response.data)

        # Manually create a due schedule in DB for excluded project
        due_schedule = ScanSchedule(
            project_id=self.proj_excluded.id,
            product_id=self.excluded_portfolio.id,
            enabled=True,
            cadence='daily',
            local_time='02:00',
            timezone='Europe/Istanbul',
            next_run_at=datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc).replace(tzinfo=None),
        )
        db.session.add(due_schedule)
        db.session.commit()

        # Run due schedules
        summary = schedule_service.run_due_schedules(
            self.app, session=db.session, now=datetime(2026, 1, 2, 0, 0, tzinfo=timezone.utc)
        )
        self.assertEqual(summary['claimed'], 1)
        self.assertEqual(summary['skipped'], 1)
        self.assertEqual(summary['queued'], 0)

        db.session.refresh(due_schedule)
        self.assertIsNotNone(due_schedule.last_error)
        self.assertIn('excluded by policy', due_schedule.last_error)

    def test_queued_job_dispatch_rejected_when_project_is_excluded(self):
        """A queued job whose project becomes excluded is rejected at dispatch time to DEAD_LETTER."""
        proj_dynamic = NativeProject(name='proj-dynamic', prod_type_id=self.active_portfolio.id)
        db.session.add(proj_dynamic)
        db.session.flush()
        env_dynamic = NativeEnvironment(
            name='prod', product_id=proj_dynamic.id, status='active',
            source_code_management_uri='https://gitlab.example.com/secops/proj-dynamic'
        )
        db.session.add(env_dynamic)
        db.session.commit()

        job = ms.enqueue_manual_scan(
            db.session,
            environment=env_dynamic,
            scm={'project_path': 'secops/proj-dynamic'},
            ref='main',
            commit_sha='a' * 40,
            scanners=['Trivy'],
            requested_by=self.admin,
        )
        db.session.commit()
        self.assertEqual(job.status, ms.QUEUED)
        self.assertIsNotNone(ms.active_slot_for(db.session, env_dynamic.id))

        # Now exclude the project (e.g. move to excluded portfolio)
        proj_dynamic.prod_type_id = self.excluded_portfolio.id
        db.session.commit()

        # Attempt to dispatch
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertFalse(result['dispatched'])
        self.assertIn('excluded by policy', result['reason'])

        db.session.refresh(job)
        self.assertEqual(job.status, ms.DEAD_LETTER)
        self.assertIn('Dispatch rejected: project', job.error)
        # Verify active slot released
        self.assertIsNone(ms.active_slot_for(db.session, env_dynamic.id))
        # Verify no K8s job was dispatched
        self.assertEqual(len(self.transport.jobs), 0)

    def test_running_job_callback_rejected_when_project_is_excluded(self):
        """A running job whose project becomes excluded handles callback as terminal rejection."""
        proj_running = NativeProject(name='proj-running', prod_type_id=self.active_portfolio.id)
        db.session.add(proj_running)
        db.session.flush()
        env_running = NativeEnvironment(
            name='prod', product_id=proj_running.id, status='active',
            source_code_management_uri='https://gitlab.example.com/secops/proj-running'
        )
        db.session.add(env_running)
        db.session.commit()

        job = ms.enqueue_manual_scan(
            db.session,
            environment=env_running,
            scm={'project_path': 'secops/proj-running'},
            ref='main',
            commit_sha='a' * 40,
            scanners=['Trivy'],
            requested_by=self.admin,
        )
        db.session.commit()

        # Dispatch job so it reaches RUNNING and generates secrets
        res = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertTrue(res['dispatched'])
        db.session.refresh(job)
        task = job.tasks[0]
        token = self._token(job)

        # Advance to running
        ms.advance_to(db.session, job, ms.RUNNING)
        db.session.commit()

        # Now project becomes excluded before report arrives
        proj_running.prod_type_id = self.excluded_portfolio.id
        db.session.commit()

        # Runner delivers report
        res = callback_service.ingest_report(
            db.session,
            job_id=job.id,
            task_id=task.id,
            raw_token=token,
            attempt=job.attempt,
            report_kind='trivy_report',
            filename='trivy-report.json',
            payload=TRIVY_REPORT,
            reported_checksum=sha256_hex(TRIVY_REPORT),
            exit_code=0,
        )
        self.assertEqual(res['scan_status'], 'rejected')
        self.assertEqual(res['code'], 'project_excluded')

        # Verify job is DEAD_LETTER, not retried, slot released, credentials revoked
        db.session.refresh(job)
        self.assertEqual(job.status, ms.DEAD_LETTER)
        self.assertIsNone(ms.active_slot_for(db.session, env_running.id))
        self.assertIsNotNone(job.credentials[0].revoked_at)

        # Verify zero findings were created
        from models.native import NativeTest
        findings_count = db.session.query(NativeFinding).join(
            NativeTest, NativeFinding.test_id == NativeTest.id
        ).filter(NativeTest.environment_id == env_running.id).count()
        self.assertEqual(findings_count, 0)

    def test_committed_receipt_replay_succeeds_even_if_project_excluded(self):
        """A previously imported report can be replayed idempotently after exclusion."""
        from models.native import NativeTest

        proj = NativeProject(name='proj-replay', prod_type_id=self.active_portfolio.id)
        db.session.add(proj)
        db.session.flush()
        env = NativeEnvironment(
            name='prod', product_id=proj.id, status='active',
            source_code_management_uri='https://gitlab.example.com/secops/proj-replay'
        )
        db.session.add(env)
        db.session.commit()

        job = ms.enqueue_manual_scan(
            db.session,
            environment=env,
            scm={'project_path': 'secops/proj-replay'},
            ref='main',
            commit_sha='a' * 40,
            scanners=['Trivy'],
            requested_by=self.admin,
        )
        db.session.commit()
        res = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertTrue(res['dispatched'])
        db.session.refresh(job)
        task = job.tasks[0]
        token = self._token(job)
        ms.advance_to(db.session, job, ms.RUNNING)
        db.session.commit()

        # First delivery succeeds
        first_res = callback_service.ingest_report(
            db.session,
            job_id=job.id,
            task_id=task.id,
            raw_token=token,
            attempt=job.attempt,
            report_kind='trivy_report',
            filename='trivy-report.json',
            payload=TRIVY_REPORT,
            reported_checksum=sha256_hex(TRIVY_REPORT),
            exit_code=0,
        )
        self.assertEqual(first_res['scan_status'], 'ok')
        self.assertIsNotNone(first_res['import_id'])
        initial_findings = db.session.query(NativeFinding).join(
            NativeTest, NativeFinding.test_id == NativeTest.id
        ).filter(NativeTest.environment_id == env.id).count()
        self.assertGreater(initial_findings, 0)

        # Now project becomes excluded
        proj.prod_type_id = self.excluded_portfolio.id
        db.session.commit()

        # Replay of the exact same delivery succeeds idempotently
        replay_res = callback_service.ingest_report(
            db.session,
            job_id=job.id,
            task_id=task.id,
            raw_token=token,
            attempt=job.attempt,
            report_kind='trivy_report',
            filename='trivy-report.json',
            payload=TRIVY_REPORT,
            reported_checksum=sha256_hex(TRIVY_REPORT),
            exit_code=0,
        )
        self.assertTrue(replay_res['duplicate'])
        self.assertEqual(replay_res['import_id'], first_res['import_id'])

        # Total findings unchanged
        after_findings = db.session.query(NativeFinding).join(
            NativeTest, NativeFinding.test_id == NativeTest.id
        ).filter(NativeTest.environment_id == env.id).count()
        self.assertEqual(after_findings, initial_findings)
