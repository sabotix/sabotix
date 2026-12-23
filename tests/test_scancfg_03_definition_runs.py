"""SCANCFG-03: scan definitions at the centre of their runs and schedules (internal plan SCANCFG-03
runs.md).

What is pinned here:

* the definitions list: Run now and Schedule for the people who may run and schedule scans (none for a viewer), and
  each row's last run and next scheduled run;
* Run now: the Run scan form opened with the definition fixed (read only), only the environment and the branch left;
* the Run scan form's "Keep these settings": the definition and the schedule are saved with the job in one
  transaction, a duplicate name or a refused scan leaves nothing behind, "Save only" saves without a run, and a
  schedule needs the definition;
* the job page's "Save as definition" and "Schedule this", with the forms filled from the job;
* the schedule form: every schedule runs a definition (owner decision 2026-10-23), picked or saved from the settings;
* the definition's edit page lists its runs and schedules, and the project page's Scan menu counts the definitions;
* migration 254: a definition for each schedule without one whose settings fit one, twice in a row the same.
"""
import os
import sys
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from models import db
from models.dashboard import AuditLog
from models.manual_scan import ManualScanJob, ManualScanTask, ScanDefinition, ScanDefinitionRevision, ScanSchedule
from models.native import NativeEnvironment, NativeProjectMember
from services import manual_scan_service as ms
from services import scan_definition_runs as runs
from services import scan_definition_service as sds
from tests.manual_scan_test_utils import TRIVY_SHA, ManualScanTestBase


class _Base(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Semgrep,Gitleaks')
        self.viewer = self.make_user('user-viewer')
        db.session.add(NativeProjectMember(product_id=self.project.id, user_id=self.viewer.id, access_level='viewer'))
        db.session.commit()
        self.base = f'/project/{self.project.id}/scan-definitions'

    def definition(self, name='trivy-svc', scanner='Trivy', **kwargs):
        kwargs.setdefault('scope_paths', ['svc'])
        return sds.create_definition(db.session, self.maintainer, project_id=self.project.id, name=name,
                                     scanner=scanner, **kwargs)

    def job(self, *, definition=None, scanner='Trivy', scope=('svc',), snapshot=None, status='succeeded'):
        job = ManualScanJob(environment_id=self.environment.id, project_id=self.project.id, status=status,
                            requested_by_id=self.maintainer.id, ref='main', commit_sha=TRIVY_SHA,
                            scope_paths=list(scope), config_snapshot=dict(snapshot or {}),
                            definition_id=definition.id if definition is not None else None,
                            definition_version=definition.version if definition is not None else None)
        db.session.add(job)
        db.session.flush()
        db.session.add(ManualScanTask(job_id=job.id, scanner=scanner, scope_paths=list(scope)))
        db.session.commit()
        return job

    def html(self, path, **query):
        response = self.client.get(path, query_string=query) if query else self.client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return response.get_data(as_text=True)

    def audit_actions(self):
        return [row.action for row in db.session.query(AuditLog).order_by(AuditLog.id).all()]


class DefinitionsListTest(_Base):

    def test_a_maintainer_gets_run_now_and_schedule_and_a_viewer_gets_neither(self):
        made = self.definition()
        bound = self.definition(name='bound', environment_id=self.environment.id)
        self.login(self.maintainer.id)
        html = self.html(self.base)
        self.assertIn('data-definition-run-now', html)
        self.assertIn(f'definition_id={made.id}', html)
        self.assertIn(f'/scans/schedules?project_id={self.project.id}&amp;definition_id={made.id}', html)
        # A definition bound to one environment runs there (Run now carries it) and is not offered to a schedule.
        self.assertIn(f'definition_id={bound.id}&amp;environment_id={self.environment.id}', html)
        self.assertNotIn(f'/scans/schedules?project_id={self.project.id}&amp;definition_id={bound.id}"', html)
        self.login(self.viewer.id)
        html = self.html(self.base)
        self.assertNotIn('data-definition-run-now', html)
        self.assertNotIn('data-definition-schedule-link', html)
        self.assertIn('data-definition-last-run', html, 'everyone who reads the list sees the last run')

    def test_each_row_shows_its_last_run_and_its_next_scheduled_run(self):
        made = self.definition()
        other = self.definition(name='never-ran')
        self.job(definition=made, status='failed')
        latest = self.job(definition=made, status='succeeded')
        schedule = ScanSchedule(project_id=self.project.id, product_id=self.portfolio.id, enabled=True,
                                cadence='daily', local_time='04:00', definition_id=made.id, scanners=['Trivy'],
                                scope_paths=['svc'], next_run_at=ms._now())
        db.session.add(schedule)
        db.session.commit()
        self.login(self.viewer.id)
        html = self.html(self.base)
        row = html[html.index(f'data-definition-id="{made.id}"'):]
        row = row[:row.index('</tr>')]
        self.assertIn(f'/scans/{latest.id}"', row)
        next_cell = row.split('data-definition-next-run')[1].split('</td>')[0]
        self.assertNotIn('—', next_cell, 'the schedule that runs it says when')
        other_row = html[html.index(f'data-definition-id="{other.id}"'):]
        other_row = other_row[:other_row.index('</tr>')]
        self.assertNotIn('/scans/', other_row.split('data-definition-last-run')[1].split('</td>')[0])
        self.assertIn('—', other_row.split('data-definition-next-run')[1].split('</td>')[0])


class RunNowTest(_Base):

    def test_run_now_opens_the_form_with_the_definition_fixed_on_the_only_environment(self):
        made = self.definition(options={'ignore_unfixed': True})
        self.login(self.maintainer.id)
        response = self.client.get('/scans/run', query_string={'project_id': self.project.id,
                                                               'definition_id': made.id})
        self.assertEqual(response.status_code, 302, 'one environment: the form opens on it')
        self.assertIn(f'environment_id={self.environment.id}', response.headers['Location'])
        html = self.html(response.headers['Location'])
        self.assertIn(f'data-definition-locked="{made.id}"', html)
        self.assertIn(f'name="definition_id" value="{made.id}"', html)
        self.assertNotIn('name="scanner"', html, 'the scanner comes from the definition')
        self.assertNotIn('data-definition-select', html)
        self.assertNotIn('data-keep-settings', html)

    def test_run_now_is_refused_to_a_viewer(self):
        made = self.definition()
        self.login(self.viewer.id)
        response = self.client.get('/scans/run', query_string={'project_id': self.project.id,
                                                               'definition_id': made.id})
        self.assertEqual(response.status_code, 403)


def _fake_enqueue(session, environment, **kwargs):
    """`prepare_and_enqueue` as far as this feature cares: it runs the definition it was given and commits once."""
    definition = kwargs['definition']
    assert isinstance(definition, ScanDefinition) and definition.id, kwargs
    assert kwargs['scanners'] is None and kwargs['scope_paths'] is None
    job = ManualScanJob(environment_id=environment.id, project_id=environment.product_id, status='queued',
                        requested_by_id='user-maintainer', ref=kwargs['ref'], commit_sha=TRIVY_SHA,
                        definition_id=definition.id, definition_version=definition.version)
    session.add(job)
    session.commit()
    return job


class KeepTheseSettingsTest(_Base):

    def submit(self, **data):
        base = {'environment_id': str(self.environment.id), 'ref': 'main', 'scanner': 'Semgrep',
                'scope': 'services/api', 'semgrep_rulesets': 'p/default'}
        base.update(data)
        return self.client.post('/scans/run', data=base)

    def counts(self):
        return (db.session.query(ScanDefinition).count(), db.session.query(ScanSchedule).count(),
                db.session.query(ManualScanJob).count())

    def test_run_now_and_save_commits_the_definition_the_schedule_and_the_job_together(self):
        self.login(self.maintainer.id)
        with patch('routes.manual_scans.scm.prepare_and_enqueue', side_effect=_fake_enqueue), \
                patch('routes.manual_scans.runner.dispatch_job', return_value={'dispatched': True}), \
                patch('services.scan_definition_service.ms.normalize_semgrep_rulesets',
                      side_effect=lambda raw, settings: list(raw)):
            response = self.submit(save_definition='on', definition_name='', save_schedule='on',
                                   schedule_cadence='weekly', schedule_weekday='2', schedule_local_time='05:30',
                                   action='run')
        self.assertEqual(response.status_code, 302)
        db.session.expire_all()
        definition = db.session.query(ScanDefinition).one()
        self.assertEqual((definition.name, definition.scanner, definition.scope_paths, definition.options),
                         ('semgrep-services-api-main', 'Semgrep', ['services/api'], {'rulesets': ['p/default']}))
        schedule = db.session.query(ScanSchedule).one()
        self.assertEqual((schedule.definition_id, schedule.cadence, schedule.weekday, schedule.local_time),
                         (definition.id, 'weekly', 2, '05:30'))
        self.assertEqual(db.session.query(ManualScanJob).one().definition_id, definition.id)
        actions = self.audit_actions()
        self.assertIn('scan_definition_created', actions)
        self.assertIn('scan_schedule_created', actions)
        self.assertEqual(db.session.query(ScanDefinitionRevision).count(), 1)

    def test_a_duplicate_name_rolls_everything_back_and_runs_nothing(self):
        self.definition(name='taken', scanner='Trivy')
        before = self.counts()
        self.login(self.maintainer.id)
        with patch('routes.manual_scans.scm.prepare_and_enqueue') as enqueue:
            response = self.submit(scanner='Trivy', semgrep_rulesets='', save_definition='on',
                                   definition_name='TAKEN', save_schedule='on', action='run')
        self.assertEqual(response.status_code, 302)
        enqueue.assert_not_called()
        db.session.expire_all()
        self.assertEqual(self.counts(), before)
        self.assertIn('definition_name=TAKEN', response.headers['Location'], 'the form comes back as typed')
        self.assertIn('already has a scan definition called', self.html(response.headers['Location']))

    def test_a_refused_scan_saves_neither_the_definition_nor_the_schedule(self):
        self.login(self.maintainer.id)
        with patch('routes.manual_scans.scm.prepare_and_enqueue',
                   side_effect=ms.ManualScanConflict('Another scan is already queued or running for this '
                                                     'Environment.')):
            response = self.submit(scanner='Trivy', semgrep_rulesets='', save_definition='on',
                                   save_schedule='on', action='run')
        self.assertEqual(response.status_code, 302)
        db.session.expire_all()
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertIn('were not saved either', self.html(response.headers['Location']))

    def test_save_only_saves_the_definition_and_the_schedule_without_a_run(self):
        self.login(self.maintainer.id)
        with patch('routes.manual_scans.scm.prepare_and_enqueue') as enqueue:
            response = self.submit(scanner='Trivy', semgrep_rulesets='', save_definition='on',
                                   definition_name='nightly-trivy', save_schedule='on', action='save_only')
        enqueue.assert_not_called()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(self.base), response.headers['Location'])
        db.session.expire_all()
        definition = db.session.query(ScanDefinition).one()
        self.assertEqual(definition.name, 'nightly-trivy')
        self.assertEqual(db.session.query(ScanSchedule).one().definition_id, definition.id)
        self.assertEqual(db.session.query(ManualScanJob).count(), 0)

    def test_a_schedule_without_save_as_definition_is_refused(self):
        self.login(self.maintainer.id)
        with patch('routes.manual_scans.scm.prepare_and_enqueue') as enqueue:
            response = self.submit(scanner='Trivy', save_schedule='on', action='run')
        enqueue.assert_not_called()
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertIn('tick &#34;Save as a definition&#34; as well', self.html(response.headers['Location']))

    def test_the_form_offers_the_section_and_its_buttons(self):
        self.login(self.maintainer.id)
        html = self.html('/scans/run', environment_id=self.environment.id, project_id=self.project.id,
                         ref='main', scanner='Semgrep', scope='services/api')
        self.assertIn('data-keep-settings', html)
        self.assertIn('value="semgrep-services-api-main"', html)
        self.assertIn('name="action" value="save_only"', html)


class JobPageTest(_Base):

    def test_a_plain_run_offers_save_as_definition_and_the_form_is_filled_from_it(self):
        job = self.job(scanner='Semgrep', scope=('web',), snapshot={'semgrep_rulesets': ['p/owasp-top-ten']})
        self.login(self.maintainer.id)
        html = self.html(f'/scans/{job.id}')
        self.assertIn('data-keep-offer', html)
        definition_url = f'{self.base}/new?scanner=Semgrep&amp;from_job={job.id}'
        self.assertIn(definition_url, html)
        form = self.html(definition_url.replace('&amp;', '&'))
        self.assertIn('value="semgrep-web-main"', form)
        self.assertIn('>web</textarea>', form)
        schedule_form = self.html('/scans/schedules', project_id=self.project.id, from_job=job.id)
        self.assertIn('value="semgrep-web-main"', schedule_form)
        self.assertIn('data-schedule-rulesets', schedule_form)

    def test_no_offer_to_a_viewer_nor_for_a_run_from_a_definition(self):
        plain = self.job()
        made = self.definition()
        from_definition = self.job(definition=made, snapshot={'definition_name': made.name})
        self.login(self.viewer.id)
        self.assertNotIn('data-keep-offer', self.html(f'/scans/{plain.id}'))
        self.login(self.maintainer.id)
        self.assertNotIn('data-keep-offer', self.html(f'/scans/{from_definition.id}'))


class ScheduleFormTest(_Base):

    def post(self, **data):
        base = {'project_id': str(self.project.id), 'cadence': 'daily', 'local_time': '03:15', 'enabled': 'on'}
        base.update(data)
        return self.client.post('/scans/schedules', data=base)

    def test_the_list_schedule_button_preselects_the_definition(self):
        first = self.definition(name='first')
        second = self.definition(name='second')
        self.login(self.maintainer.id)
        html = self.html('/scans/schedules', project_id=self.project.id, definition_id=second.id)
        self.assertRegex(html, rf'value="{second.id}"\s+data-scanner="Trivy"[^>]*selected')
        self.assertNotRegex(html, rf'value="{first.id}"\s+data-scanner="Trivy"[^>]*selected')

    def test_new_settings_are_saved_as_a_definition_with_the_schedule(self):
        self.login(self.maintainer.id)
        response = self.post(definition_mode='new', scanners='Gitleaks', scope='src',
                             new_definition_name='secrets-nightly')
        self.assertEqual(response.status_code, 302)
        db.session.expire_all()
        definition = db.session.query(ScanDefinition).one()
        self.assertEqual((definition.name, definition.scanner, definition.scope_paths),
                         ('secrets-nightly', 'Gitleaks', ['src']))
        self.assertEqual(db.session.query(ScanSchedule).one().definition_id, definition.id)

    def test_a_schedule_without_a_definition_is_refused_and_nothing_is_saved(self):
        self.login(self.maintainer.id)
        self.assertEqual(self.post(definition_mode='existing').status_code, 302)
        self.assertEqual(self.post(definition_mode='new', scanners=['Trivy', 'Semgrep']).status_code, 302)
        with self.app.app_context():
            self.assertRaises(sds.ScanDefinitionError, runs.stage_schedule, db.session, self.maintainer,
                              project=self.project, definition=None, cadence='daily', weekday=None,
                              local_time='03:00', staged_audit=[])
        db.session.rollback()
        self.assertEqual((db.session.query(ScanDefinition).count(), db.session.query(ScanSchedule).count()), (0, 0))


class EditPageAndMenuTest(_Base):

    def test_the_edit_page_lists_the_runs_and_the_schedules(self):
        made = self.definition()
        job = self.job(definition=made)
        schedule = ScanSchedule(project_id=self.project.id, product_id=self.portfolio.id, enabled=True,
                                cadence='daily', local_time='04:00', definition_id=made.id, scanners=['Trivy'],
                                scope_paths=['svc'])
        db.session.add(schedule)
        db.session.commit()
        self.login(self.maintainer.id)
        html = self.html(f'{self.base}/{made.id}/edit')
        self.assertIn(f'data-definition-run="{job.id}"', html)
        self.assertIn(f'data-definition-schedule="{schedule.id}"', html)
        fresh = self.definition(name='fresh')
        html = self.html(f'{self.base}/{fresh.id}/edit')
        self.assertIn('data-definition-runs-empty', html)
        self.assertIn('data-definition-schedules-empty', html)

    def test_the_scan_menu_counts_the_definitions_the_project_can_run(self):
        self.definition(name='one')
        self.definition(name='two')
        self.definition(name='off', enabled=False)
        admin = self.make_user('user-admin', role='admin')
        sds.create_definition(db.session, admin, product_type_id=self.portfolio.id, name='tpl', scanner='Gitleaks')
        sds.create_definition(db.session, admin, product_type_id=self.portfolio.id, name='one', scanner='Gitleaks')
        self.assertEqual(runs.runnable_count(db.session, self.project), 3, 'one, two and the template tpl')
        self.login(self.viewer.id)
        html = self.html(f'/project/{self.project.id}')
        self.assertIn('data-project-scan-definitions-count="3"', html)


class Migration254Test(_Base):

    def schedule(self, project_id, scanners, scope=('svc',), definition_id=None):
        schedule = ScanSchedule(project_id=project_id, product_id=self.portfolio.id, enabled=True, cadence='daily',
                                local_time='04:00', scanners=list(scanners), scope_paths=list(scope),
                                definition_id=definition_id)
        db.session.add(schedule)
        db.session.commit()
        return schedule.id

    def test_each_schedule_without_a_definition_gets_one_and_a_second_run_changes_nothing(self):
        from models.native import NativeProject
        from services.migration_service import _migrate_254_schedule_definitions as m254
        own = self.definition(name='kept')
        project_id = self.project.id
        own_id = own.id
        second = NativeProject(name='second-project', prod_type_id=self.portfolio.id)
        third = NativeProject(name='third-project', prod_type_id=self.portfolio.id)
        db.session.add_all([second, third])
        db.session.commit()
        single = self.schedule(self.project.id, ['Trivy'])
        several = self.schedule(second.id, ['Trivy', 'Semgrep'])
        has_one = self.schedule(third.id, ['Trivy'], definition_id=None)
        # The third project's schedule already runs a definition: never touched.
        third_definition = sds.create_definition(db.session, self.make_user('user-admin', role='admin'),
                                                 project_id=third.id, name=f'trivy-schedule-{single}',
                                                 scanner='Trivy')
        third_definition_id = third_definition.id
        db.session.query(ScanSchedule).filter_by(id=has_one).update({'definition_id': third_definition_id})
        db.session.commit()
        db.session.remove()

        self.assertTrue(m254(self.app))
        rows = {row.id: row for row in db.session.query(ScanSchedule).all()}
        made = db.session.get(ScanDefinition, rows[single].definition_id)
        self.assertEqual((made.project_id, made.name, made.scanner, made.scope_paths, made.options, made.enabled),
                         (project_id, f'trivy-schedule-{single}', 'Trivy', ['svc'], {}, True))
        revision = db.session.query(ScanDefinitionRevision).filter_by(definition_id=made.id).one()
        self.assertEqual((revision.version, revision.actor_type, revision.change_summary),
                         (1, 'system', f'migration 254: from scan schedule {single}'))
        self.assertIsNone(rows[several].definition_id, 'several scanners do not fit one definition')
        self.assertEqual(rows[has_one].definition_id, third_definition_id)
        self.assertNotEqual(made.id, own_id)
        made_id = made.id
        definitions = db.session.query(ScanDefinition).count()
        db.session.remove()

        self.assertFalse(m254(self.app), 'a second run makes nothing')
        self.assertEqual(db.session.query(ScanDefinition).count(), definitions)

        # A re-run after the schedule lost its link (a lost history row and a manual reset) reuses the same row.
        with db.engine.begin() as conn:
            conn.execute(text('UPDATE scan_schedule SET definition_id = NULL WHERE id = :id'), {'id': single})
        self.assertTrue(m254(self.app))
        db.session.remove()
        self.assertEqual(db.session.query(ScanDefinition).count(), definitions)
        self.assertEqual(db.session.get(ScanSchedule, single).definition_id, made_id)

    def test_a_taken_name_gets_a_suffix(self):
        from services.migration_service import _migrate_254_schedule_definitions as m254
        single = self.schedule(self.project.id, ['Semgrep'], scope=())
        self.definition(name=f'semgrep-schedule-{single}', scanner='Semgrep')
        db.session.remove()
        self.assertTrue(m254(self.app))
        schedule = db.session.get(ScanSchedule, single)
        self.assertEqual(db.session.get(ScanDefinition, schedule.definition_id).name, f'semgrep-schedule-{single}-2')

    def test_the_migration_is_listed_under_its_number(self):
        from services import migration_service
        names = [name for name, _ in migration_service._migration_list()]
        self.assertEqual([name for name in names if name.startswith('254_')], ['254_schedule_definitions'])


class SuggestNameTest(_Base):

    def test_the_suggestion_takes_only_what_a_name_may_hold(self):
        self.assertEqual(runs.suggest_name('Trivy Image', [], 'refs/heads/release/v2.4'), 'trivy-image-release-v2.4')
        self.assertEqual(runs.suggest_name('Semgrep', ['a/b', 'c'], None), 'semgrep-a-b-c')
        self.assertEqual(len(runs.suggest_name('Semgrep', ['x' * 200], 'main')), sds.NAME_MAX_LENGTH)
        sds.validate_name(runs.suggest_name('Gitleaks', ['weird path!'], 'feat/üñí'))
