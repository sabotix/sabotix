"""MS-RUN-DEV-01: a Project's developer starts a manual scan; the rest stays with maintainers.

Owner decision 2026-10-25. The Run scan menu item showed for writers, but the form listed only Projects where the user
was a maintainer or owner, so a developer opened an empty form. Starting (the form, its scope check, its POST, "Run
now" of a saved definition, the Project page's Scan menu) is now developer and up (`SCAN_START_LEVELS`); a viewer, an
outsider with no grant and the read-only manager still cannot. Cancelling, scan schedules and writing saved
definitions (also through the run form's "Keep these settings") stay maintainer and up (`MAINTAINER_LEVELS`).
"""
import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from models import db
from models.dashboard import AuditLog
from models.manual_scan import ManualScanJob, ScanDefinition, ScanSchedule
from models.native import NativeProjectMember
from services import manual_scan_service as ms
from services import scan_definition_service as sds
from services.action_capability_service import ActionCapabilityService
from tests.manual_scan_test_utils import ManualScanTestBase


class _Reachable:
    @staticmethod
    def available():
        return True

    @staticmethod
    def list_jobs(namespace=None, label_selector=None):
        return []


class DeveloperStartsAScanTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Semgrep,Gitleaks')
        self.developer = self.make_user('user-developer')
        self.viewer = self.make_user('user-viewer')
        for user, level in ((self.developer, 'developer'), (self.viewer, 'viewer')):
            db.session.add(NativeProjectMember(product_id=self.project.id, user_id=user.id, access_level=level))
        db.session.commit()
        self.outsider = self.make_user('user-outsider')        # no grant: the read-only baseline
        self.manager = self.make_user('user-manager', role='manager')
        self.base = f'/project/{self.project.id}/scan-definitions'

    # -- helpers -------------------------------------------------------------
    def definition(self, name='trivy-svc', scanner='Trivy', **kwargs):
        kwargs.setdefault('scope_paths', ['services/api'])
        return sds.create_definition(db.session, self.maintainer, project_id=self.project.id, name=name,
                                     scanner=scanner, **kwargs)

    def admin_user(self):
        return self.make_user('user-admin', role='admin')

    def get(self, path, **query):
        with patch('services.k8s_scan_job_service.default_client', return_value=_Reachable()):
            return self.client.get(path, query_string=query)

    def post_run(self, **data):
        base = {'environment_id': str(self.environment.id), 'ref': 'main', 'scope': 'services/api',
                'scanner': 'Trivy'}
        base.update(data)
        with patch('services.k8s_scan_job_service.default_client', return_value=_Reachable()):
            return self.client.post('/scans/run', data=base)

    def jobs(self):
        return db.session.query(ManualScanJob).count()

    def flashes(self):
        with self.client.session_transaction() as sess:
            return ' '.join(message for _, message in sess.get('_flashes', []))

    # -- a developer starts a scan -------------------------------------------
    def test_the_run_form_lists_the_projects_environments_for_a_developer(self):
        self.login(self.developer.id)
        response = self.get('/scans/run')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('Tag Release', html)
        self.assertNotIn('No environment you can scan has an SCM connection configured', html)

    def test_the_form_with_an_environment_opens_without_the_keep_settings_section(self):
        self.login(self.developer.id)
        html = self.get('/scans/run', environment_id=self.environment.id, ref='main').get_data(as_text=True)
        self.assertNotIn('data-keep-settings', html)
        self.assertNotIn('data-keep-save-only', html)
        self.login(self.maintainer.id)
        html = self.get('/scans/run', environment_id=self.environment.id, ref='main').get_data(as_text=True)
        self.assertIn('data-keep-settings', html)

    def test_the_scope_check_preview_works_for_a_developer(self):
        self.login(self.developer.id)
        response = self.get('/scans/run', environment_id=self.environment.id, ref='main', scope='services/api')
        self.assertEqual(response.status_code, 200)
        self.assertIn('services/api', response.get_data(as_text=True))
        response = self.client.post('/scans/preview', data={'environment_id': self.environment.id, 'ref': 'main'})
        self.assertEqual(response.status_code, 302)

    def test_a_developer_queues_a_scan_and_the_audit_row_is_the_maintainers(self):
        self.login(self.developer.id)
        response = self.post_run()
        self.assertEqual(response.status_code, 302)
        job = db.session.query(ManualScanJob).one()
        self.assertEqual((job.requested_by_id, job.scope_paths), (self.developer.id, ['services/api']))
        self.assertIn(f'/scans/{job.id}', response.headers['Location'])
        detail = f'Manual scan queued for environment {self.environment.id} ({self.environment.name})'
        row = db.session.query(AuditLog).filter_by(action='manual_scan_enqueued').one()
        self.assertEqual((row.user_id, row.actor_type, row.detail), (self.developer.id, 'human', detail))

    def test_the_one_active_job_per_environment_still_holds_for_a_developer(self):
        self.login(self.developer.id)
        self.assertEqual(self.post_run().status_code, 302)
        self.assertEqual(self.post_run().status_code, 302)       # refused with a message, back on the form
        self.assertEqual(self.jobs(), 1)

    def test_run_now_of_a_saved_definition_works_for_a_developer(self):
        made = self.definition()
        self.login(self.developer.id)
        html = self.get(self.base).get_data(as_text=True)
        self.assertIn('data-definition-run-now', html)
        self.assertNotIn('data-definition-schedule-link', html, 'Schedule stays with the maintainers')
        self.assertNotIn('data-definition-new', html)
        response = self.get('/scans/run', project_id=self.project.id, definition_id=made.id)
        self.assertEqual(response.status_code, 302, 'one environment: the form reopens on it')
        response = self.post_run(definition_id=str(made.id), scope='')
        self.assertEqual(response.status_code, 302)
        job = db.session.query(ManualScanJob).one()
        self.assertEqual((job.definition_id, job.requested_by_id), (made.id, self.developer.id))

    def test_run_now_of_another_projects_definition_is_a_404(self):
        from models.native import NativeProject
        other = NativeProject(name='other-service', prod_type_id=self.portfolio.id)
        db.session.add(other)
        db.session.commit()
        foreign = sds.create_definition(db.session, self.admin_user(), project_id=other.id, name='x',
                                        scanner='Trivy', scope_paths=['svc'])
        self.login(self.developer.id)
        self.assertEqual(self.post_run(definition_id=str(foreign.id)).status_code, 404)
        self.assertEqual(self.jobs(), 0)

    def test_the_project_scan_menu_capability_is_open_to_a_developer_but_not_the_schedule(self):
        run = ActionCapabilityService.can_project_run_scan(db.session, self.developer, self.project.id)
        schedule = ActionCapabilityService.can_project_schedule(db.session, self.developer, self.project.id)
        self.assertTrue(run.allowed)
        self.assertFalse(schedule.allowed)

    # -- what stays maintainer and up ----------------------------------------
    def test_a_developer_cannot_cancel_or_retry_a_scan(self):
        job = self.enqueue()
        self.login(self.developer.id)
        for action in ('cancel', 'retry'):
            self.assertEqual(self.client.post(f'/scans/{job.id}/{action}', data={}).status_code, 403, action)
        self.assertNotEqual(db.session.get(ManualScanJob, job.id).status, ms.CANCELLED)

    def test_a_developer_reads_the_job_page_without_the_cancel_button_or_the_log(self):
        job = self.enqueue()
        self.login(self.developer.id)
        self.assertEqual(self.client.get(f'/scans/{job.id}').status_code, 200)
        self.assertEqual(self.client.get(f'/scans/{job.id}/logs.json').status_code, 403)

    def test_a_developer_cannot_create_a_scan_schedule(self):
        made = self.definition()
        self.login(self.developer.id)
        response = self.client.post('/scans/schedules', data={
            'project_id': self.project.id, 'definition_mode': 'existing', 'definition_id': made.id,
            'cadence': 'daily', 'local_time': '02:00'})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(db.session.query(ScanSchedule).count(), 0)

    def test_the_schedule_form_lists_no_project_for_a_developer(self):
        self.login(self.developer.id)
        option = '>demo-service</option>'
        response = self.get('/scans/schedules', project_id=self.project.id)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(option, response.get_data(as_text=True))
        self.login(self.maintainer.id)
        self.assertIn(option, self.get('/scans/schedules', project_id=self.project.id).get_data(as_text=True))

    def test_a_developer_cannot_delete_a_schedule(self):
        made = self.definition()
        schedule = ScanSchedule(product_id=self.portfolio.id, project_id=self.project.id, definition_id=made.id,
                                cadence='daily', local_time='02:00', scanners=['Trivy'], enabled=True)
        db.session.add(schedule)
        db.session.commit()
        self.login(self.developer.id)
        self.assertEqual(self.client.post(f'/scans/schedules/{schedule.id}/delete').status_code, 403)
        self.assertEqual(db.session.query(ScanSchedule).count(), 1)

    def test_a_developer_cannot_create_or_edit_a_definition(self):
        made = self.definition()
        self.login(self.developer.id)
        form = {'name': 'by-developer', 'scanner': 'Trivy', 'scope_paths': 'svc'}
        self.assertEqual(self.client.get(f'{self.base}/new').status_code, 403)
        self.assertEqual(self.client.post(f'{self.base}/new', data=form).status_code, 403)
        self.assertEqual(self.client.get(f'{self.base}/{made.id}/edit').status_code, 403)
        self.assertEqual(self.client.post(f'{self.base}/{made.id}/edit', data=form).status_code, 403)
        self.assertEqual(self.client.post(f'{self.base}/{made.id}/delete').status_code, 403)
        self.assertEqual(db.session.query(ScanDefinition).count(), 1)
        self.assertEqual(db.session.get(ScanDefinition, made.id).version, 1)

    def test_keep_these_settings_from_the_run_form_is_refused_for_a_developer_and_nothing_runs(self):
        self.login(self.developer.id)
        for extra in ({'save_definition': 'on', 'definition_name': 'kept'},
                      {'save_definition': 'on', 'save_schedule': 'on', 'schedule_cadence': 'daily'},
                      {'save_definition': 'on', 'action': 'save_only', 'scanner': 'Semgrep'}):
            response = self.post_run(**extra)
            self.assertEqual(response.status_code, 302)
            self.assertIn('may change its scan definitions', self.flashes())
        self.assertEqual((self.jobs(), db.session.query(ScanDefinition).count(),
                          db.session.query(ScanSchedule).count()), (0, 0, 0))

    def test_the_job_page_offers_a_developer_no_save_or_schedule(self):
        job = self.enqueue(scanners=['Trivy'])
        self.login(self.maintainer.id)
        self.assertIn('data-keep-offer', self.client.get(f'/scans/{job.id}').get_data(as_text=True))
        self.login(self.developer.id)
        self.assertNotIn('data-keep-offer', self.client.get(f'/scans/{job.id}').get_data(as_text=True))

    # -- who still cannot start ----------------------------------------------
    def test_a_viewer_an_outsider_and_a_manager_cannot_start_a_scan(self):
        for user in (self.viewer, self.outsider, self.manager):
            self.login(user.id)
            self.assertEqual(self.get('/scans/run', environment_id=self.environment.id).status_code, 403, user.id)
            self.assertEqual(self.post_run().status_code, 403, user.id)
            html = self.get('/scans/run').get_data(as_text=True)
            self.assertNotIn('Tag Release', html, user.id)
            self.assertIn('No environment you can scan has an SCM connection configured', html, user.id)
        self.assertEqual(self.jobs(), 0)

    def test_a_viewer_gets_no_run_now_and_no_run_capability(self):
        self.definition()
        for user in (self.viewer, self.outsider, self.manager):
            self.login(user.id)
            self.assertNotIn('data-definition-run-now', self.client.get(self.base).get_data(as_text=True), user.id)
            self.assertFalse(ActionCapabilityService.can_project_run_scan(db.session, user, self.project.id).allowed)

    def test_the_levels_are_split_not_widened(self):
        from routes.manual_scans import MAINTAINER_LEVELS, SCAN_START_LEVELS
        self.assertEqual(MAINTAINER_LEVELS, ('maintainer', 'owner'))
        self.assertEqual(SCAN_START_LEVELS, ('developer', 'maintainer', 'owner'))
        self.assertEqual(sds.DEFINITION_WRITE_LEVELS, MAINTAINER_LEVELS)
