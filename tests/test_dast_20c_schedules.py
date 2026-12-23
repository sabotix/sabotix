"""DAST-20-C: a saved DAST (ZAP) definition on a schedule. Against PostgreSQL.

Plan: internal plan DAST-20 (section 5, "Schedules"); owner decision Q2. Not run on a laptop: the VM runs it.

- `assert_schedulable` accepts a ZAP definition; `stage_schedule` stores it (`definition_id`, scanner ZAP, the window is
  the schedule's `local_time`) with an audit row that names the host and the mode, and no SCM address is needed;
- the schedule job runs it in the definition's own Environment: a DAST job (no ref, no commit), the schedule as requester,
  the existing per-slot claim as the only claim; the host list, the per-host limit, ZAP's setup and an inactive Environment
  are refused at each scheduled enqueue with a sentence on the schedule, and queue nothing;
- the Schedules page lists a Project that has only a DAST Environment, offers the definition, shows the red active-scan
  line on the form option and in the table, and saves the schedule for a maintainer (a developer gets 403);
- a repository definition's schedule is unchanged (its Environment needs an SCM address and a previous ref).
"""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('SECOPS_SKIP_DOTENV', '1')

from models import db
from models.dashboard import AuditLog
from models.manual_scan import ManualScanJob, ScanSchedule
from models.native import NativeEnvironment, NativeProject, NativeProjectMember
from services import dast_scan_host_service as hosts
from services import scan_definition_runs as runs
from services import scan_definition_service as sds
from services import scan_schedule_service
from tests.test_dast_20c_api_trigger import HOST, TARGET, DastBase


class ScheduleBase(DastBase):

    def schedule(self, definition=None, user=None, project=None):
        staged = []
        row, _ = runs.stage_schedule(
            db.session, user or self.maintainer, project=project or self.project,
            definition=definition or self.definition, cadence='daily', weekday=None, local_time='03:30',
            staged_audit=staged)
        runs.commit_staged(db.session, staged)
        return row

    def make_due(self, row):
        row.next_run_at = (datetime.now(timezone.utc) - timedelta(minutes=1)).replace(tzinfo=None)
        db.session.commit()

    def run_job(self):
        return scan_schedule_service.run_due_schedules(self.app, session=db.session)

    def reload(self, row):
        db.session.expire_all()
        return db.session.get(ScanSchedule, row.id)


class StageScheduleTest(ScheduleBase):

    def test_a_zap_definition_is_schedulable_without_a_repository(self):
        sds.assert_schedulable(self.definition)                     # accepts it
        self.assertIsNone(self.dast_env.source_code_management_uri)
        row = self.schedule()
        self.assertEqual((row.definition_id, row.scanners, row.local_time, row.project_id),
                         (self.definition.id, ['ZAP'], '03:30', self.project.id))
        self.assertIsNotNone(row.next_run_at)
        audit = (db.session.query(AuditLog).filter(AuditLog.action == 'scan_schedule_created')
                 .order_by(AuditLog.id.desc()).first())
        self.assertIn(f'DAST passive scan of {HOST}', audit.detail)
        self.assertNotIn('internal-path', audit.detail)

    def test_the_audit_row_of_an_active_schedule_says_active(self):
        hosts.add_host(db.session, self.admin, product_type_id=self.portfolio.id, host='active.example.com',
                       active_allowed=True)
        active = self.zap_definition(name='active-dev', environment=self.second_env,
                                     target='https://active.example.com/', mode='active')
        self.schedule(active)
        audit = (db.session.query(AuditLog).filter(AuditLog.action == 'scan_schedule_created')
                 .order_by(AuditLog.id.desc()).first())
        self.assertIn('DAST active scan of active.example.com', audit.detail)

    def test_only_a_maintainer_schedules_it_and_zap_must_be_set_up(self):
        with self.assertRaises(sds.ScanDefinitionForbidden):
            self.schedule(user=self.developer)
        db.session.rollback()
        from unittest.mock import patch
        with patch.dict(os.environ, {'MANUAL_SCAN_IMAGE__ZAP': ''}), self.assertRaises(sds.ScanDefinitionError):
            self.schedule()
        db.session.rollback()
        self.assertEqual(db.session.query(ScanSchedule).count(), 0)

    def test_a_zap_row_without_an_environment_is_refused_with_a_sentence(self):
        row = db.session.get(type(self.definition), self.definition.id)
        row.environment_id = None
        db.session.commit()
        with self.assertRaises(sds.ScanDefinitionError) as caught:
            sds.assert_schedulable(row)
        self.assertIn('one environment', str(caught.exception))


class RunDueSchedulesTest(ScheduleBase):

    def test_a_due_schedule_queues_a_dast_job_in_the_definitions_environment(self):
        row = self.schedule()
        self.make_due(row)
        summary = self.run_job()
        self.assertEqual((summary['due'], summary['claimed'], summary['queued'], summary['skipped'],
                          summary['failed']), (1, 1, 1, 0, 0))
        job = db.session.query(ManualScanJob).one()
        self.assertEqual((job.kind, job.environment_id, job.target_host, job.ref, job.commit_sha),
                         ('dast', self.dast_env.id, HOST, None, None))
        self.assertEqual(job.requested_by_id, f'schedule:{row.id}')
        self.assertEqual((job.definition_id, job.definition_version), (self.definition.id, 1))
        self.assertEqual(job.config_snapshot['dast_target_url'], TARGET)
        audit = (db.session.query(AuditLog).filter(AuditLog.action == 'scheduled_scan_enqueued')
                 .order_by(AuditLog.id.desc()).first())
        self.assertIn(f'by schedule #{row.id}', audit.detail)
        self.assertIn(f'target host {HOST} (passive)', audit.detail)
        row = self.reload(row)
        self.assertIsNone(row.last_error)
        self.assertIsNotNone(row.last_success_at)

    def test_the_repository_environment_is_not_scanned_and_a_second_run_does_not_double_claim(self):
        row = self.schedule()
        self.make_due(row)
        self.run_job()
        self.assertEqual({job.environment_id for job in db.session.query(ManualScanJob).all()}, {self.dast_env.id})
        # The slot was claimed: the same worker finding nothing due, nothing more is queued.
        again = self.run_job()
        self.assertEqual((again['due'], again['queued']), (0, 0))
        self.assertEqual(db.session.query(ManualScanJob).count(), 1)

    def test_the_host_list_is_asked_at_every_scheduled_enqueue(self):
        row = self.schedule()
        host_row = next(r for r in hosts.list_product_rows(db.session, self.portfolio.id) if r.host == HOST)
        hosts.set_disabled(db.session, self.admin, host_row.id, True)
        self.make_due(row)
        summary = self.run_job()
        self.assertEqual((summary['queued'], summary['skipped']), (0, 1))
        self.assertEqual(db.session.query(ManualScanJob).count(), 0)
        self.assertIn('DAST Baseline', self.reload(row).last_error)

    def test_a_host_with_a_scan_in_flight_is_skipped_with_a_sentence(self):
        staging = self.zap_definition(name='staging', environment=self.second_env)
        from services import dast_scan_service as dast
        dast.prepare_and_enqueue_dast(db.session, self.second_env, staging, requested_by=self.maintainer)
        db.session.commit()
        row = self.schedule()
        self.make_due(row)
        summary = self.run_job()
        self.assertEqual((summary['queued'], summary['skipped']), (0, 1))
        self.assertEqual(db.session.query(ManualScanJob).count(), 1)
        self.assertIn(HOST, self.reload(row).last_error)

    def test_zap_not_set_up_at_run_time_skips_and_keeps_the_schedule(self):
        from unittest.mock import patch
        row = self.schedule()
        self.make_due(row)
        with patch.dict(os.environ, {'MANUAL_SCAN_IMAGE__ZAP': ''}):
            summary = self.run_job()
        self.assertEqual((summary['queued'], summary['skipped']), (0, 1))
        row = self.reload(row)
        self.assertTrue(row.enabled)
        self.assertIsNotNone(row.last_error)
        self.assertEqual(db.session.query(ManualScanJob).count(), 0)

    def test_an_inactive_environment_is_skipped_with_a_sentence(self):
        row = self.schedule()
        env = db.session.get(NativeEnvironment, self.dast_env.id)
        env.status = 'inactive'
        self.make_due(row)
        db.session.commit()
        summary = self.run_job()
        self.assertEqual((summary['queued'], summary['skipped']), (0, 1))
        self.assertIn('no active environment', self.reload(row).last_error)

    def test_a_repository_definition_schedule_is_unchanged(self):
        sds.create_definition(db.session, self.admin, project_id=self.project.id, name='trivy-default',
                              scanner='Trivy', options={})
        trivy = db.session.query(type(self.definition)).filter_by(name='trivy-default').one()
        row = self.schedule(trivy)
        self.make_due(row)
        summary = self.run_job()
        # The repository Environment has no previous scan, so there is no ref: skipped as before, and the DAST
        # Environment (no repository) is not touched.
        self.assertEqual((summary['queued'], summary['skipped']), (0, 1))
        self.assertIn('no previous scan ref', self.reload(row).last_error)
        self.assertEqual(db.session.query(ManualScanJob).count(), 0)


class SchedulesPageTest(ScheduleBase):

    def setUp(self):
        super().setUp()
        # A Project whose only Environment is a DAST one (no repository), on the host list of its Product.
        self.dast_only = NativeProject(name='dast-only', prod_type_id=self.portfolio.id)
        db.session.add(self.dast_only)
        db.session.flush()
        self.only_env = NativeEnvironment(name='DAST Baseline', product_id=self.dast_only.id)
        db.session.add(self.only_env)
        db.session.add(NativeProjectMember(product_id=self.dast_only.id, user_id=self.maintainer.id,
                                           access_level='maintainer'))
        db.session.add(NativeProjectMember(product_id=self.dast_only.id, user_id=self.developer.id,
                                           access_level='developer'))
        db.session.commit()
        self.only_definition = self.zap_definition(name='only-dast', environment=self.only_env,
                                                   project_id=self.dast_only.id)

    def page(self, user, **query):
        self.login(user.id)
        return self.client.get('/scans/schedules', query_string=query)

    def test_a_project_with_only_a_dast_environment_is_offered_with_its_definition(self):
        html = self.page(self.maintainer, project_id=self.dast_only.id).get_data(as_text=True)
        self.assertIn('dast-only', html)
        self.assertIn('only-dast', html)
        self.assertIn('data-schedule-dast-note', html)
        self.assertNotIn('data-schedule-active', html)

    def test_a_developer_is_not_offered_it(self):
        html = self.page(self.developer, project_id=self.dast_only.id).get_data(as_text=True)
        self.assertNotIn('only-dast', html)

    def test_the_form_saves_the_schedule_for_a_maintainer_and_refuses_a_developer(self):
        data = {'project_id': self.dast_only.id, 'definition_mode': 'existing', 'definition_id': self.only_definition.id,
                'cadence': 'daily', 'local_time': '01:15', 'enabled': 'on'}
        self.login(self.developer.id)
        self.assertEqual(self.client.post('/scans/schedules', data=data).status_code, 403)
        self.login(self.maintainer.id)
        response = self.client.post('/scans/schedules', data=data)
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:300])
        row = db.session.query(ScanSchedule).filter_by(project_id=self.dast_only.id).one()
        self.assertEqual((row.definition_id, row.scanners, row.local_time), (self.only_definition.id, ['ZAP'], '01:15'))

    def test_a_repository_definition_still_needs_a_repository_environment(self):
        sds.create_definition(db.session, self.admin, project_id=self.dast_only.id, name='trivy-default',
                              scanner='Trivy', options={})
        trivy = db.session.query(type(self.definition)).filter_by(name='trivy-default',
                                                                   project_id=self.dast_only.id).one()
        self.login(self.maintainer.id)
        data = {'project_id': self.dast_only.id, 'definition_mode': 'existing', 'definition_id': trivy.id,
                'cadence': 'daily', 'local_time': '01:15', 'enabled': 'on'}
        response = self.client.post('/scans/schedules', data=data)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(db.session.query(ScanSchedule).count(), 0)

    def test_the_red_line_of_an_active_definition_is_on_the_form_and_in_the_table(self):
        hosts.add_host(db.session, self.admin, product_type_id=self.portfolio.id, host='active.example.com',
                       active_allowed=True)
        active = self.zap_definition(name='active-only', environment=self.only_env, project_id=self.dast_only.id,
                                     target='https://active.example.com/', mode='active')
        self.schedule(active, project=self.dast_only)
        html = self.page(self.maintainer, project_id=self.dast_only.id).get_data(as_text=True)
        line = 'ZAP submits forms and sends attack payloads to active.example.com'
        self.assertIn('data-schedule-active', html)
        self.assertIn(line, html)
        # The picker carries the sentence of each active definition; the passive one carries none.
        self.assertIn(f'data-warning="Active scan: {line}', html)
        self.assertIn('data-warning=""', html)
