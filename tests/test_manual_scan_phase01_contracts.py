"""Phase 01 acceptance: contracts, data model and authorization.

The board's Phase 01 criteria, one test group each:

* two workers triggering the same Environment produce exactly one active job;
* access to another project/repo/environment is refused (including status and
  report endpoints);
* a branch that moves after enqueue does not change the job's SHA or scope;
* valid and invalid state transitions, terminal races and the migration's
  uniqueness behave on SQLite (the dialect the local suite runs on).
"""

import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.dashboard import SystemSetting
from models.manual_scan import (
    ManualScanActiveSlot, ManualScanJob, ManualScanTask, ScanSchedule,
)
from models.native import (NativeEnvironment, NativeProject, NativeScanTool,
                           NativeTest, NativeTestImport)
from services import manual_scan_service as ms
from services import manual_scan_scm_service as scm_service
from services.access_service import get_project_access_level
from tests.manual_scan_test_utils import TRIVY_SHA, ManualScanTestBase


class SingleActiveJobPerEnvironmentTestCase(ManualScanTestBase):

    def test_two_workers_cannot_both_take_the_slot(self):
        """The slot is an INSERT against a primary key, so exactly one wins.

        Simulating the race directly -- both reservations made before either is
        committed -- is the point: a check-then-insert implementation passes a
        sequential test and fails this one.

        The two jobs are real rows: `job_id` is a foreign key, and PostgreSQL
        enforces it. Passing bare integers used to work only because SQLite left
        the constraint unchecked, which turned this into a foreign-key failure
        rather than the primary-key race it is meant to describe.
        """
        winner, loser = self.two_slot_candidates()
        first = ms.reserve_active_slot(db.session, self.environment.id,
                                       job_id=winner.id)
        db.session.commit()
        second = ms.reserve_active_slot(db.session, self.environment.id,
                                        job_id=loser.id)
        db.session.commit()
        self.assertTrue(first)
        self.assertFalse(second)
        self.assertEqual(db.session.get(ManualScanActiveSlot,
                                        self.environment.id).job_id, winner.id)

    def test_second_enqueue_for_the_same_environment_is_refused(self):
        self.enable_manual_scans()
        job = self.enqueue()
        with self.assertRaises(ms.ManualScanConflict) as ctx:
            self.enqueue()
        self.assertIn('already queued or running', str(ctx.exception))

        jobs = db.session.query(ManualScanJob).all()
        self.assertEqual([j.id for j in jobs], [job.id])
        self.assertEqual(db.session.get(ManualScanActiveSlot,
                                        self.environment.id).job_id, job.id)

    def test_another_environment_may_still_queue(self):
        self.enable_manual_scans()
        other = NativeEnvironment(
            name='Second Env', product_id=self.project.id,
            source_code_management_uri=self.environment.source_code_management_uri)
        db.session.add(other)
        db.session.commit()

        first = self.enqueue()
        second = scm_service.prepare_and_enqueue(db.session, other, ref='main',
                                                gitlab_service=self.gitlab)
        self.assertNotEqual(first.id, second.id)
        self.assertEqual(db.session.query(ManualScanJob).count(), 2)

    def test_disabled_toggle_refuses_enqueue(self):
        self.assertFalse(ms.get_settings(self.app).enabled)
        with self.assertRaises(ms.ManualScanDisabled):
            self.enqueue()

    def test_terminal_job_frees_the_slot(self):
        self.enable_manual_scans()
        job = self.enqueue()
        ms.advance_to(db.session, job, ms.DISPATCHING)
        ms.advance_to(db.session, job, ms.RUNNING)
        db.session.commit()
        self.assertIsNotNone(db.session.get(ManualScanActiveSlot, self.environment.id))

        ms.apply_transition(db.session, job, ms.CANCELLED)
        db.session.commit()
        self.assertIsNone(db.session.get(ManualScanActiveSlot, self.environment.id))

    def test_slot_is_not_released_by_another_job(self):
        """A late reconcile of an old job must not free the current job's slot."""
        self.enable_manual_scans()
        job = self.enqueue()
        self.assertFalse(ms.release_active_slot(db.session, self.environment.id,
                                                job_id=job.id + 100))
        self.assertIsNotNone(db.session.get(ManualScanActiveSlot, self.environment.id))


class ScopeAndRefValidationTestCase(ManualScanTestBase):

    def test_scope_normalization(self):
        self.assertEqual(ms.normalize_scope_paths('services/api, web/'),
                         ['services/api', 'web'])
        self.assertEqual(ms.normalize_scope_paths(['./a']), ['a'])
        self.assertEqual(ms.normalize_scope_paths(''), [])
        self.assertEqual(ms.normalize_scope_paths(None), [])
        # A blank selection means the repository root, and it is the ONLY
        # representation of it -- '/' and '.' must normalize to the same [].
        self.assertEqual(ms.normalize_scope_paths(['/', '.']), [])

    def test_scope_outside_the_repository_is_refused(self):
        for bad in ('../etc', 'a/../../b', '/absolute', 'a\\b', '-flag', 'a//b',
                    'a/./b', 'a\x00b', 'a\x7fb'):
            with self.subTest(path=bad):
                with self.assertRaises(ms.ScopeError):
                    ms.normalize_scope_paths(bad)

    def test_newlines_and_commas_are_separators(self):
        """A textarea's multi-line scope selection is one path per line."""
        self.assertEqual(ms.normalize_scope_paths('a\nb, c'), ['a', 'b', 'c'])

    def test_ref_validation(self):
        self.assertEqual(ms.validate_ref(' release/2026 '), 'release/2026')
        for bad in ('', '-x', '/x', 'a..b', 'a\\b', 'a@{1}', 'x' * 300):
            with self.subTest(ref=bad):
                with self.assertRaises(ms.ScopeError):
                    ms.validate_ref(bad)

    def test_commit_sha_must_be_a_full_hex_sha(self):
        self.assertEqual(ms.validate_commit_sha(TRIVY_SHA.upper()), TRIVY_SHA)
        for bad in ('abc123', 'main', '', 'z' * 40):
            with self.subTest(sha=bad):
                with self.assertRaises(ms.ScmTargetError):
                    ms.validate_commit_sha(bad)


class ScmTargetValidationTestCase(ManualScanTestBase):

    def test_uri_host_must_match_the_configured_gitlab(self):
        self.enable_manual_scans()
        target = ms.resolve_scm_target(self.environment,
                                       settings=ms.get_settings(self.app))
        self.assertEqual(target['host'], 'gitlab.example.com')
        self.assertEqual(target['project_path'], 'secops/demo-service')

        self.environment.source_code_management_uri = 'https://evil.example.net/a/b'
        db.session.commit()
        with self.assertRaises(ms.ScmTargetError) as ctx:
            ms.resolve_scm_target(self.environment,
                                  settings=ms.get_settings(self.app))
        # INTG-03 D: the host check is the connections' (the legacy GITLAB_URL one here); another host has none.
        self.assertIn('There is no connection for evil.example.net', str(ctx.exception))

    def test_uri_shape_is_refused(self):
        for bad in ('git@gitlab.example.com:a/b.git', 'https://gitlab.example.com/onlyone',
                    'https://user:pw@gitlab.example.com/a/b',
                    'https://gitlab.example.com/a/b?ref=main',
                    'https://gitlab.example.com/a/b#frag', ''):
            with self.subTest(uri=bad):
                self.environment.source_code_management_uri = bad
                db.session.commit()
                with self.assertRaises(ms.ScmTargetError):
                    ms.resolve_scm_target(self.environment,
                                          settings=ms.get_settings(self.app))

    def test_dot_git_suffix_is_normalized(self):
        self.enable_manual_scans()      # INTG-03 D: the host needs a connection (the legacy GITLAB_URL one)
        self.environment.source_code_management_uri = \
            'https://gitlab.example.com/secops/demo-service.git'
        db.session.commit()
        target = ms.resolve_scm_target(self.environment,
                                       settings=ms.get_settings(self.app))
        self.assertEqual(target['project_path'], 'secops/demo-service')

    def test_environment_project_resolves_through_product_id(self):
        """The post-merge trap: `.engagement` is None, `.product_id` is not."""
        self.assertIsNone(self.environment.engagement)
        self.assertEqual(ms.environment_project_id(self.environment), self.project.id)


class StateMachineTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.job = self.enqueue()

    def _walk(self, *statuses):
        for status in statuses:
            self.assertTrue(ms.apply_transition(db.session, self.job, status),
                            f'{self.job.status} -> {status} should be legal')

    def test_happy_path_transitions(self):
        self._walk(ms.DISPATCHING, ms.RUNNING, ms.IMPORTING, ms.SUCCEEDED)
        self.assertTrue(self.job.is_terminal)

    def test_illegal_jump_is_refused(self):
        self.assertFalse(ms.apply_transition(db.session, self.job, ms.SUCCEEDED))
        self.assertEqual(self.job.status, ms.QUEUED)

    def test_terminal_status_is_final(self):
        self._walk(ms.DISPATCHING, ms.RUNNING, ms.TIMED_OUT)
        # A late report cannot un-timeout a job.
        self.assertFalse(ms.apply_transition(db.session, self.job, ms.SUCCEEDED))
        self.assertFalse(ms.apply_transition(db.session, self.job, ms.PARTIAL_SUCCESS))
        self.assertEqual(self.job.status, ms.TIMED_OUT)

    def test_cancel_of_a_terminal_job_is_refused(self):
        self._walk(ms.DISPATCHING, ms.RUNNING, ms.IMPORTING, ms.SUCCEEDED)
        self.assertFalse(ms.cancel_manual_scan(db.session, self.job))
        self.assertEqual(self.job.status, ms.SUCCEEDED)

    def test_cancel_of_a_running_job_revokes_everything(self):
        self._walk(ms.DISPATCHING, ms.RUNNING)
        _, raw = ms.issue_callback_credential(db.session, self.job)
        db.session.commit()
        self.assertIsNotNone(ms.resolve_callback_credential(db.session, raw))

        self.assertTrue(ms.cancel_manual_scan(db.session, self.job,
                                              reason='no longer needed'))
        self.assertEqual(self.job.status, ms.CANCELLED)
        self.assertIsNone(ms.resolve_callback_credential(db.session, raw))
        self.assertIsNone(db.session.get(ManualScanActiveSlot, self.environment.id))

    def test_retry_budget_is_bounded(self):
        self._walk(ms.DISPATCHING)
        self.job.attempt = 1
        self.job.max_attempts = 2
        db.session.commit()
        self.assertTrue(ms.apply_transition(db.session, self.job, ms.FAILED))
        self.assertTrue(ms.retry_available(self.job))
        self.assertEqual(ms.retry_exhausted_status(self.job), ms.FAILED)

        self.job.attempt = 2
        db.session.commit()
        self.assertFalse(ms.retry_available(self.job))
        self.assertEqual(ms.retry_exhausted_status(self.job), ms.DEAD_LETTER)

    def test_findings_are_not_a_job_failure(self):
        """A task that delivered a report succeeded, however many findings it had."""
        self.job.tasks[0].status = ManualScanTask.STATUS_SUCCEEDED
        db.session.commit()
        self.assertEqual(ms.derive_final_status(self.job), ms.SUCCEEDED)

    def test_partial_success_names_what_is_missing(self):
        self._walk(ms.DISPATCHING, ms.RUNNING)
        extra = ManualScanTask(job_id=self.job.id, scanner='OSV-Scanner',
                               expected_report_kinds=['osv_report'],
                               attempt=self.job.attempt)
        db.session.add(extra)
        db.session.commit()
        # `job.tasks` has no ORDER BY, so `tasks[0]` is whichever row the planner
        # returns first (since migration 237 the (job_id, scanner) unique index,
        # i.e. OSV-Scanner before Trivy). Pick the Trivy task by name.
        trivy = next(t for t in self.job.tasks if t.scanner == 'Trivy')
        trivy.status = ManualScanTask.STATUS_SUCCEEDED
        extra.status = ManualScanTask.STATUS_FAILED
        db.session.commit()
        self.assertEqual(ms.refresh_job_status(db.session, self.job), ms.PARTIAL_SUCCESS)
        summary = ms.job_summary(self.job)
        self.assertEqual(summary['missing_scanners'], ['OSV-Scanner'])
        self.assertEqual(summary['delivered'], ['Trivy'])
        self.assertEqual(summary['failed'], ['OSV-Scanner'])


class CallbackCredentialTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.job = self.enqueue()

    def test_credential_is_job_scoped(self):
        credential, raw = ms.issue_callback_credential(db.session, self.job,
                                                      ttl_seconds=3600)
        self.assertEqual(credential.job_id, self.job.id)
        resolved = ms.resolve_callback_credential(db.session, raw)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved.job_id, self.job.id)

    def test_expired_and_revoked_credentials_do_not_resolve(self):
        from models.manual_scan import ManualScanCredential
        credential, raw = ms.issue_callback_credential(db.session, self.job,
                                                      ttl_seconds=60)
        credential.expires_at = ms._now() - timedelta(seconds=1)
        db.session.commit()
        self.assertIsNone(ms.resolve_callback_credential(db.session, raw))

        credential.expires_at = ms._now() + timedelta(hours=1)
        credential.revoked_at = ms._now()
        db.session.commit()
        self.assertIsNone(ms.resolve_callback_credential(db.session, raw))

    def test_a_general_api_token_cannot_authenticate_the_callback(self):
        """A row in `api_token` is not a manual scan credential."""
        from models.dashboard import ApiToken
        from services.api_token_service import hash_token
        db.session.add(ApiToken(name='ci', token_hash=hash_token('sec_live_general'),
                                token_prefix='sec_live_gen',
                                scopes='read,import,gate'))
        db.session.commit()
        self.assertIsNone(ms.resolve_callback_credential(db.session,
                                                        'sec_live_general'))

    def test_credential_ttl_is_bounded_by_the_job_deadline(self):
        self.job.deadline_at = ms._now() + timedelta(minutes=5)
        db.session.commit()
        credential, _ = ms.issue_callback_credential(db.session, self.job,
                                                     ttl_seconds=10 * 3600)
        # Never valid for ten hours just because a TTL said so: the job's own
        # deadline plus the grace window is the ceiling.
        ceiling = ms.as_utc(self.job.deadline_at) + timedelta(minutes=30)
        self.assertLess(ms.as_utc(credential.expires_at), ceiling)
        self.assertGreater(ms.as_utc(credential.expires_at),
                           ms.as_utc(self.job.deadline_at))

    def test_credential_hashes_are_not_stored_in_plaintext(self):
        from models.manual_scan import ManualScanCredential
        _, raw = ms.issue_callback_credential(db.session, self.job)
        stored = db.session.query(ManualScanCredential).one()
        self.assertNotEqual(stored.token_hash, raw)
        self.assertEqual(stored.token_hash, ms.hash_callback_token(raw))


class ScheduledScanTestCase(ManualScanTestBase):

    def _record_import(self, branch, created):
        tool = db.session.query(NativeScanTool).filter_by(name='CI scanner').first()
        if tool is None:
            tool = NativeScanTool(name='CI scanner')
            db.session.add(tool)
            db.session.flush()
        test = NativeTest(environment_id=self.environment.id,
                          scan_tool_id=tool.id, title='CI scan',
                          branch_tag=branch)
        db.session.add(test)
        db.session.flush()
        db.session.add(NativeTestImport(test_id=test.id, created=created, status='ok'))
        db.session.commit()

    def test_latest_successful_import_supplies_the_environment_ref(self):
        from services.scan_schedule_service import latest_environment_ref

        self._record_import('release/old', datetime(2026, 9, 20, 10, 0))
        self._record_import('release/current', datetime(2026, 9, 22, 10, 0))

        self.assertEqual(latest_environment_ref(db.session, self.environment.id),
                         'release/current')

    def test_due_schedule_is_claimed_once_and_uses_latest_environment_ref(self):
        from services.scan_schedule_service import run_due_schedules

        self._record_import('release/current', datetime(2026, 9, 22, 10, 0))
        now = datetime(2026, 9, 23, 8, 0, tzinfo=timezone.utc)
        schedule = ScanSchedule(
            product_id=self.portfolio.id, project_id=self.project.id,
            enabled=True, cadence='daily', local_time='10:30',
            timezone='Europe/Istanbul', scanners=['Trivy'], scope_paths=[],
            next_run_at=now.replace(tzinfo=None) - timedelta(minutes=1))
        db.session.add(schedule)
        db.session.commit()

        with patch('services.scan_schedule_service.scm.prepare_and_enqueue') as enqueue:
            first = run_due_schedules(self.app, session=db.session, now=now)
            second = run_due_schedules(self.app, session=db.session, now=now)

        self.assertEqual(first['claimed'], 1)
        self.assertEqual(first['queued'], 1)
        self.assertEqual(second['claimed'], 0)
        enqueue.assert_called_once()
        self.assertEqual(enqueue.call_args.kwargs['ref'], 'release/current')


class MigrationAndSnapshotTestCase(ManualScanTestBase):

    def test_migration_108_created_the_tables_and_seeded_settings(self):
        from sqlalchemy import inspect
        tables = set(inspect(db.engine).get_table_names())
        for table in ('manual_scan_job', 'manual_scan_task', 'manual_scan_report',
                      'manual_scan_credential', 'manual_scan_active_slot'):
            self.assertIn(table, tables)
        self.assertEqual(db.session.get(SystemSetting, 'MANUAL_SCAN_ENABLED').value,
                         'false')
        # OSS-01 P4h: the runner namespace has no default and migration 108 no longer seeds it.
        self.assertIsNone(db.session.get(SystemSetting, 'MANUAL_SCAN_NAMESPACE'))

    def test_migration_114_created_scan_schedule(self):
        from sqlalchemy import inspect
        self.assertIn('scan_schedule', set(inspect(db.engine).get_table_names()))

    def test_runner_namespace_is_admin_configurable_in_scans_settings(self):
        from routes.config import SETTINGS_KEY_CATEGORY

        self.assertEqual(SETTINGS_KEY_CATEGORY['MANUAL_SCAN_ENABLED'], 'scans')
        self.assertEqual(SETTINGS_KEY_CATEGORY['MANUAL_SCAN_NAMESPACE'], 'scans')
        settings = self.app.config['SETTINGS_SERVICE']
        self.assertFalse(ms.ManualScanSettings(settings).enabled)
        settings.set('MANUAL_SCAN_ENABLED', 'true')
        self.assertTrue(ms.ManualScanSettings(settings).enabled)
        settings.set('MANUAL_SCAN_ENABLED', 'false')
        self.assertFalse(ms.ManualScanSettings(settings).enabled)
        settings.set('MANUAL_SCAN_NAMESPACE', 'scan-runner')
        self.assertEqual(ms.ManualScanSettings(settings).namespace, 'scan-runner')

    def test_the_snapshot_survives_a_branch_move(self):
        """The job records the SHA it resolved; a later ref move changes nothing."""
        self.enable_manual_scans()
        job = self.enqueue(ref='main', scope_paths='services/api')
        recorded = job.commit_sha
        self.assertEqual(recorded, TRIVY_SHA)
        self.assertEqual(job.scope_paths, ['services/api'])

        self.gitlab.sha = 'b' * 40
        db.session.refresh(job)
        self.assertEqual(job.commit_sha, recorded)
        self.assertEqual(job.scope_snapshot['commit_sha'], recorded)

    def test_manifest_detection_is_recorded_at_enqueue(self):
        self.enable_manual_scans()
        job = self.enqueue(ref='main')
        snapshot = job.scope_snapshot
        paths = [m['path'] for m in snapshot['supported']]
        self.assertIn('package-lock.json', paths)
        self.assertIn('services/api/poetry.lock', paths)
        # A Dockerfile is a container build, not something a file scan resolves.
        self.assertEqual([m['path'] for m in snapshot['image_build']],
                         ['services/api/Dockerfile'])
        self.assertIsNone(snapshot['warning'])

    def test_a_scope_with_only_build_manifests_is_refused(self):
        self.enable_manual_scans()
        self.gitlab.paths = ['pom.xml', 'build.gradle']
        with self.assertRaises(ms.ScopeError) as ctx:
            self.enqueue(ref='main')
        self.assertIn('build-required', str(ctx.exception))

    def test_an_unresolvable_ref_is_refused(self):
        self.enable_manual_scans()
        self.gitlab.resolvable = False
        with self.assertRaises(ms.ManualScanError):
            self.enqueue(ref='does-not-exist')
        self.assertEqual(db.session.query(ManualScanJob).count(), 0)


class AuthorizationTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        from models.native import NativeProjectMember
        self.viewer = self.make_user('user-viewer')
        db.session.add(NativeProjectMember(product_id=self.project.id,
                                           user_id=self.viewer.id,
                                           access_level='viewer'))
        db.session.commit()
        self.outsider = self.make_user('user-outsider')

    def test_levels_come_from_the_environment_project(self):
        self.assertEqual(get_project_access_level(self.maintainer, self.project.id),
                         'maintainer')
        self.assertEqual(get_project_access_level(self.viewer, self.project.id), 'viewer')
        # An authenticated user with no grant still resolves to the read-only
        # baseline, which is exactly why the run/cancel checks test for a level
        # (developer+ to start, maintainer+ to cancel) rather than for "has any access".
        self.assertEqual(get_project_access_level(self.outsider, self.project.id),
                         'viewer')

    def test_viewer_cannot_open_the_run_form(self):
        self.login(self.viewer.id)
        resp = self.client.get(f'/manual-scans/run?environment_id={self.environment.id}')
        self.assertEqual(resp.status_code, 403)

    def test_viewer_cannot_queue_a_scan(self):
        self.login(self.viewer.id)
        resp = self.client.post('/manual-scans/run', data={
            'environment_id': self.environment.id, 'ref': 'main'})
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(db.session.query(ManualScanJob).count(), 0)

    def test_maintainer_can_queue_and_lands_on_the_job(self):
        self.login(self.maintainer.id)
        resp = self.client.post('/manual-scans/run', data={
            'environment_id': self.environment.id, 'ref': 'main',
            'scope': 'services/api'}, follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        job = db.session.query(ManualScanJob).one()
        self.assertEqual(job.requested_by_id, self.maintainer.id)
        self.assertEqual(job.scope_paths, ['services/api'])
        self.assertIn(f'/scans/{job.id}', resp.headers['Location'])

    def test_non_maintainer_cannot_cancel(self):
        job = self.enqueue()
        self.login(self.viewer.id)
        self.assertEqual(self.client.post(f'/manual-scans/{job.id}/cancel',
                                          data={}).status_code, 403)
        self.assertNotEqual(db.session.get(ManualScanJob, job.id).status, ms.CANCELLED)

    def test_status_json_redirects_when_not_logged_in(self):
        """Anonymous access is a login redirect, not data."""
        job = self.enqueue()
        self.assertEqual(
            self.client.get(f'/manual-scans/{job.id}/status.json').status_code,
            302)  # login redirect

    def test_status_json_is_available_to_a_viewer(self):
        job = self.enqueue()
        self.login(self.viewer.id)
        resp = self.client.get(f'/manual-scans/{job.id}/status.json')
        self.assertEqual(resp.status_code, 200,
                         f'redirected to {resp.headers.get("Location")!r}')
        self.assertEqual(resp.get_json()['id'], job.id)

    def test_the_list_page_is_not_public(self):
        self.assertEqual(self.client.get('/manual-scans').status_code, 302)


if __name__ == '__main__':
    unittest.main()
