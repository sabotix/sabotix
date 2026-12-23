"""SCANCFG-01 phase 2: the run path of a saved scan definition.

Plan: internal plan SCANCFG-01 (phase 2). Not run by the implementer on a laptop: the VM runs it.

- `prepare_and_enqueue(definition=...)` freezes the definition's current version into `config_snapshot`
  (`apply_definition`) and records `definition_id` / `definition_version`; K7: scanner, scope and rulesets come from the
  definition only; a deleted, turned-off, foreign or other-environment definition is refused and nothing is queued;
- the argv builders read `trivy_skip_dirs`, `trivy_severity`, `trivy_ignore_unfixed`, `semgrep_severity`,
  `gitleaks_honor_repo_config` and `definition_extra_args` (validated again at dispatch, appended after the builder's own
  flags and before the targets, a separate value joined to its flag so run-scanner never takes it for a target);
- a job without a definition renders the golden manifests byte for byte;
- a schedule that names a definition runs its current version; a deleted definition turns the schedule off with a fixed
  sentence, a turned-off one skips the run;
- the callback declares the run's settings (definition, exclusions, extra arguments) into the import's scan metadata.
"""
import importlib.util
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from services import scan_definition_service as sds
from services.parsers import scan_meta
from tests import manual_scan_golden_manifests as golden
from tests.manual_scan_test_utils import ManualScanTestBase
from utils.errors import N_

ROOT = Path(__file__).resolve().parent.parent
REPORT = '/workspace/.reports/task-1.json'
BASE = {'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': ''}


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_scancfg_02', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _runner()


def _definition(scanner, options=None, extra_args=None, *, definition_id=11, version=4, name='def-x'):
    return SimpleNamespace(id=definition_id, name=name, version=version, scanner=scanner, options=options or {},
                           extra_args=extra_args or [])


def _job(scanner, options=None, extra_args=None, **base):
    return golden._job(sds.apply_definition(dict(BASE, **base), _definition(scanner, options, extra_args)))


# -- the argv builders --------------------------------------------------------------------------------------------------

def test_trivy_reads_the_definition_keys_after_its_own_flags_and_before_the_targets():
    job = _job('Trivy', {'skip_dirs': ['vendor', 'docs/api'], 'severity': ['HIGH', 'CRITICAL'], 'ignore_unfixed': True,
                         'timeout_minutes': 20},
               ['--include-dev-deps', '--skip-files', 'a.min.js', '--ignorefile', '/workspace/src/.trivyignore'])
    argv = k8s._trivy_argv(REPORT, ['app'], job=job)
    assert argv == [
        'fs', '--format', 'json', '--output', REPORT, '--scanners', 'vuln', '--no-progress', k8s.TRIVY_LIST_ALL_PKGS,
        '--skip-dirs', k8s.REPORTS_PATH,
        # RUNSCAN-07: default test-directory skips stay when extra_args does not carry `--skip-dirs`.
        '--skip-dirs', '**/tests', '--skip-dirs', '**/test', '--skip-dirs', '**/*.Tests',
        '--timeout', '20m', '--cache-dir', k8s.TRIVY_CACHE_DIR,
        *k8s.TRIVY_ALWAYS_FLAGS,                                    # RUNSCAN-06a: on every run, feed mode or not
        # normalize_scope_paths sorts the directories, so the manifest is the same whatever order they were typed in.
        '--skip-dirs=/workspace/src/docs/api', '--skip-dirs=/workspace/src/vendor', '--severity', 'HIGH,CRITICAL',
        '--ignore-unfixed', '--include-dev-deps', '--skip-files=a.min.js', '--ignorefile=/workspace/src/.trivyignore',
        '/workspace/src/app']
    # Joined values keep run-scanner's target split right (MS-TRIVY-01) and its Maven hint reading only the scope.
    assert runner.trivy_source_targets(argv) == ['/workspace/src/app']
    assert runner.maven_scan_targets(argv) == ['/workspace/src/app']
    # What a standalone value would have done: the runner would have scanned the ignore file as a second target.
    assert runner.trivy_source_targets(['fs', '--ignorefile', '/workspace/src/.trivyignore', '/workspace/src/app']) == [
        '/workspace/src/.trivyignore', '/workspace/src/app']


def test_trivy_image_reads_severity_ignore_unfixed_and_extra_args_but_never_skip_dirs():
    job = _job('Trivy Image', {'severity': ['CRITICAL'], 'ignore_unfixed': True}, ['--pkg-types', 'library'],
               trivy_skip_dirs=['vendor'])
    argv = k8s._trivy_image_argv(REPORT, [golden.IMAGE_TARGET], job=job)
    assert argv[-5:] == ['--severity', 'CRITICAL', '--ignore-unfixed', '--pkg-types=library', golden.IMAGE_TARGET]
    assert not any(arg.startswith('--skip-dirs=') for arg in argv)


def test_semgrep_reads_the_severity_levels_and_extra_args_after_its_exclusions():
    job = _job('Semgrep', {'exclude': ['tests/**'], 'exclude_rules': ['go.x'], 'severity_min': 'WARNING'},
               ['--jobs', '2', '--include', 'src/**', '--scan-unknown-extensions'])
    argv = k8s._semgrep_argv(REPORT, [], job=job)
    tail = argv[argv.index('--exclude'):]
    assert tail == ['--exclude', 'tests/**', '--exclude-rule', 'go.x', '--severity', 'WARNING', '--severity', 'ERROR',
                    '--jobs=2', '--include=src/**', '--scan-unknown-extensions', k8s.SOURCE_PATH]
    assert argv[argv.index('--metrics') + 1] == 'off'


def test_gitleaks_reads_its_exclusions_the_repository_config_switch_and_extra_args():
    job = _job('Gitleaks', {'exclude_paths': ['vendor'], 'exclude_files': ['*.min.js'], 'honor_repo_config': False},
               ['--max-target-megabytes', '5', '--enable-rule=aws-access-token'])
    argv = k8s.scanner_argv('Gitleaks', report_path=REPORT, scope_paths=['svc'], job=job)
    assert argv[argv.index('--config') + 1] == k8s.GITLEAKS_CONFIG_PATH
    assert argv[-3:] == ['--max-target-megabytes=5', '--enable-rule=aws-access-token', 'svc']
    assert k8s._gitleaks_runner_flags(job) == ['--gitleaks-exclude-dir=vendor', '--gitleaks-exclude-file=*.min.js',
                                              k8s.GITLEAKS_NO_REPO_CONFIG_FLAG]
    honoured = _job('Gitleaks', {'honor_repo_config': True})
    assert k8s.GITLEAKS_NO_REPO_CONFIG_FLAG not in k8s._gitleaks_runner_flags(honoured)
    # An option the definition leaves unset keeps the CI template's default list.
    assert k8s.gitleaks_excludes(_job('Gitleaks', {'exclude_paths': ['vendor']}))[1] == \
        k8s.GITLEAKS_DEFAULT_EXCLUDE_FILES


def test_a_definition_with_nothing_set_gives_the_argument_list_of_no_definition():
    for scanner, scope in (('Trivy', ['app']), ('Semgrep', []), ('Gitleaks', []), ('Trivy Image', [golden.IMAGE_TARGET])):
        plain = k8s.scanner_argv(scanner, report_path=REPORT, scope_paths=scope, job=golden._job(dict(BASE)))
        empty = k8s.scanner_argv(scanner, report_path=REPORT, scope_paths=scope, job=_job(scanner))
        assert empty == plain, scanner


def test_the_golden_manifests_of_jobs_without_a_definition_are_unchanged():
    expected = json.loads(golden.GOLDEN_PATH.read_text(encoding='utf-8'))
    for name, case in golden.cases().items():
        assert json.loads(json.dumps(golden.render(name, case))) == expected[name], name
    assert 'definition' not in json.dumps(expected)


@pytest.mark.parametrize('scanner', ['Trivy', 'Trivy Image', 'Semgrep', 'Gitleaks'])
def test_a_protected_flag_in_the_frozen_extra_args_is_refused_at_dispatch(scanner):
    scope = [golden.IMAGE_TARGET] if scanner == 'Trivy Image' else []
    for flag in sorted(sds.protected_flags(scanner)):
        snapshot = dict(BASE, definition_id=1, definition_scanner=scanner, definition_extra_args=[flag, 'x'])
        with pytest.raises(sds.ScanDefinitionError):
            k8s.scanner_argv(scanner, report_path=REPORT, scope_paths=scope, job=golden._job(snapshot))


def test_extra_args_reach_only_the_definitions_own_scanner_and_bad_frozen_values_are_refused():
    snapshot = dict(BASE, definition_id=1, definition_scanner='Semgrep', definition_extra_args=['--jobs', '2'])
    assert '--jobs=2' not in k8s._trivy_argv(REPORT, [], job=golden._job(snapshot))
    for builder, bad in ((k8s._trivy_argv, {'trivy_severity': 'HIGH,EVIL'}),
                         (k8s._trivy_argv, {'trivy_skip_dirs': ['../etc']}),
                         (k8s._semgrep_argv, {'semgrep_severity': ['FATAL']})):
        with pytest.raises(ms.ManualScanError):
            builder(REPORT, [], job=golden._job(dict(BASE, **bad)))


def test_extra_args_argv_joins_a_separate_value_and_keeps_the_rest():
    assert sds.extra_args_argv('Trivy', ['--parallel', '2', '--include-dev-deps', '--pkg-types=os']) == [
        '--parallel=2', '--include-dev-deps', '--pkg-types=os']
    assert sds.extra_args_argv('Trivy', []) == []
    with pytest.raises(sds.ScanDefinitionError):
        sds.extra_args_argv('Trivy', ['--server', 'x'])


# -- the runner ---------------------------------------------------------------------------------------------------------

def test_run_scanner_does_not_extend_the_repository_config_when_the_definition_says_so(tmp_path, monkeypatch):
    config = tmp_path / 'gitleaks.toml'
    source = tmp_path / 'src'
    source.mkdir()
    (source / '.gitleaks.toml').write_text('[extend]\nuseDefault = true\n', encoding='utf-8')
    monkeypatch.setattr(runner, 'GITLEAKS_CONFIG_PATH', str(config))
    monkeypatch.setattr(runner, 'SOURCE_PATH', str(source))
    monkeypatch.setattr(runner, 'run_scanner_process', lambda argv: (0, runner.StderrTail(b'')))
    base = ['--scanner', 'Gitleaks', '--report-kind', 'gitleaks_report', '--report', str(tmp_path / 'r' / 'g.json'),
            '--exit-file', str(tmp_path / 'g.exit'), '--meta-file', str(tmp_path / 'g.meta'), '--attempt', '1']
    tail = ['--', 'dir', '--config', str(config), '.']
    import tomllib
    assert runner.run_scanner(base + tail) == 0
    assert tomllib.loads(config.read_text(encoding='utf-8'))['extend'] == {'path': str(source / '.gitleaks.toml')}
    assert runner.run_scanner(base + ['--gitleaks-no-repo-config'] + tail) == 0
    assert tomllib.loads(config.read_text(encoding='utf-8'))['extend'] == {'useDefault': True}
    source_text = (ROOT / 'scan-runner' / 'runner.py').read_text(encoding='utf-8')
    assert k8s.GITLEAKS_NO_REPO_CONFIG_FLAG in source_text


# -- what the run says about itself -------------------------------------------------------------------------------------

def test_run_summary_names_the_definition_and_what_it_left_out():
    assert sds.run_summary(dict(BASE)) is None
    trivy = sds.apply_definition(dict(BASE), _definition('Trivy', {'skip_dirs': ['vendor'], 'severity': ['CRITICAL'],
                                                                   'ignore_unfixed': True}, ['--include-dev-deps']))
    assert sds.run_summary(trivy, 'Trivy') == {
        'definition_name': 'def-x', 'definition_version': 4, 'excluded_paths': ['vendor'],
        'severity_filter': ['CRITICAL'], 'ignore_unfixed': True, 'extra_args': ['--include-dev-deps']}
    semgrep = sds.apply_definition(dict(BASE, semgrep_exclude='install/**'),
                                   _definition('Semgrep', {'exclude_rules': ['go.x'], 'severity_min': 'ERROR'}))
    assert sds.run_summary(semgrep) == {
        'definition_name': 'def-x', 'definition_version': 4, 'excluded_paths': ['install/**'],
        'excluded_rules': ['go.x'], 'severity_filter': ['ERROR']}
    gitleaks = sds.apply_definition(dict(BASE), _definition('Gitleaks', {'exclude_paths': ['vendor'],
                                                                         'exclude_files': [],
                                                                         'honor_repo_config': False}))
    summary = sds.run_summary(gitleaks, 'Gitleaks')
    assert summary['excluded_paths'] == ['vendor'] and summary['repo_config_ignored'] is True


def test_declared_run_settings_reach_the_scan_metadata_only_while_declared():
    declared = {'definition_name': 'def-x', 'definition_version': 4, 'excluded_paths': ['vendor'],
                'command_line': ['forged'], 'extra_args': []}
    assert scan_meta.with_declared({'tool_version': '1'}) == {'tool_version': '1'}
    with scan_meta.declared_run_settings(declared):
        meta = scan_meta.with_declared({'tool_version': '1'})
        assert scan_meta.with_declared(None) == {'definition_name': 'def-x', 'definition_version': 4,
                                                 'excluded_paths': ['vendor']}
    assert meta == {'tool_version': '1', 'definition_name': 'def-x', 'definition_version': 4,
                    'excluded_paths': ['vendor']}
    with scan_meta.declared_run_settings(None):
        assert scan_meta.with_declared(None) is None
    for key in ('excluded_paths', 'excluded_files', 'excluded_rules', 'extra_args'):
        assert key in scan_meta._LIST_KEYS


# -- the enqueue path, the callback and the schedule (PostgreSQL) -------------------------------------------------------

class DefinitionRunTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Semgrep')

    def definition(self, **kwargs):
        from models import db
        from models.manual_scan import ScanDefinition
        row = ScanDefinition(project_id=kwargs.pop('project_id', self.project.id), name=kwargs.pop('name', 'trivy-strict'),
                             scanner=kwargs.pop('scanner', 'Trivy'), options=kwargs.pop('options', {}),
                             extra_args=kwargs.pop('extra_args', []), scope_paths=kwargs.pop('scope_paths', []),
                             enabled=kwargs.pop('enabled', True), version=kwargs.pop('version', 3), **kwargs)
        db.session.add(row)
        db.session.commit()
        return row

    def jobs(self):
        from models import db
        from models.manual_scan import ManualScanJob
        return db.session.query(ManualScanJob).count()

    def run_from(self, definition, **kwargs):
        from utils.audit import system_actor
        return self.enqueue(definition=definition, requested_by=self.maintainer, audit_action='manual_scan_enqueued',
                            audit_actor=system_actor('SCANCFG-02 test'), **kwargs)

    def test_a_run_freezes_the_definition_and_records_its_version(self):
        from models import db
        from models.dashboard import AuditLog
        row = self.definition(options={'skip_dirs': ['vendor'], 'severity': ['HIGH', 'CRITICAL']},
                              extra_args=['--include-dev-deps'], scope_paths=['services/api'])
        job = self.run_from(row.id)
        self.assertEqual((job.definition_id, job.definition_version), (row.id, 3))
        self.assertEqual([task.scanner for task in job.tasks], ['Trivy'])
        self.assertEqual(job.scope_paths, ['services/api'])
        snapshot = job.config_snapshot
        self.assertEqual(snapshot['trivy_skip_dirs'], ['vendor'])
        self.assertEqual(snapshot['trivy_severity'], 'HIGH,CRITICAL')
        self.assertEqual(snapshot['definition_extra_args'], ['--include-dev-deps'])
        self.assertEqual((snapshot['definition_name'], snapshot['definition_scanner']), ('trivy-strict', 'Trivy'))
        audit = db.session.query(AuditLog).filter(AuditLog.action == 'manual_scan_enqueued').one()
        self.assertIn('definition=trivy-strict v3', audit.detail)
        # A later edit of the definition does not change what the job runs with.
        row.options, row.version = {'skip_dirs': ['docs']}, 4
        db.session.commit()
        db.session.expire_all()
        self.assertEqual(db.session.get(type(job), job.id).config_snapshot['trivy_skip_dirs'], ['vendor'])

    def test_a_semgrep_definition_supplies_its_rulesets_and_a_job_without_one_records_none(self):
        row = self.definition(name='semgrep-go', scanner='Semgrep', options={'severity_min': 'WARNING'})
        job = self.run_from(row)
        self.assertEqual([task.scanner for task in job.tasks], ['Semgrep'])
        self.assertEqual(job.config_snapshot['semgrep_severity'], ['WARNING', 'ERROR'])
        from models import db
        from models.manual_scan import ManualScanActiveSlot
        db.session.query(ManualScanActiveSlot).delete()
        db.session.commit()
        plain = self.enqueue(requested_by=self.maintainer, scanners=['Trivy'])
        self.assertIsNone(plain.definition_id)
        self.assertIsNone(plain.definition_version)
        self.assertFalse([key for key in plain.config_snapshot if key.startswith('definition_')])

    def test_k7_the_definition_is_the_one_source_of_scanner_scope_and_rulesets(self):
        row = self.definition()
        for extra in ({'scanners': ['Trivy']}, {'scope_paths': ['services/api']}, {'semgrep_rulesets': []}):
            with self.subTest(extra=extra):
                with self.assertRaises(ms.ManualScanConflict):
                    self.run_from(row.id, **extra)
        self.assertEqual(self.jobs(), 0)

    def test_a_deleted_off_foreign_or_other_environment_definition_is_refused(self):
        from models import db
        from models.native import NativeEnvironment, NativeProject
        other_project = NativeProject(name='other-service', prod_type_id=self.portfolio.id)
        db.session.add(other_project)
        db.session.flush()
        other_env = NativeEnvironment(name='Main', product_id=self.project.id,
                                      source_code_management_uri='https://gitlab.example.com/secops/demo-service')
        db.session.add(other_env)
        db.session.commit()
        refused = [
            (self.definition(name='gone', deleted_at=datetime(2026, 10, 1), enabled=False), sds.ScanDefinitionNotFound),
            (self.definition(name='off', enabled=False), sds.ScanDefinitionError),
            (self.definition(name='foreign', project_id=other_project.id), sds.ScanDefinitionError),
            (self.definition(name='bound', environment_id=other_env.id), sds.ScanDefinitionError),
            (self.definition(name='stale', extra_args=['--output', '/tmp/x']), sds.ScanDefinitionError),
        ]
        for row, error in refused:
            with self.subTest(name=row.name):
                with self.assertRaises(error):
                    self.run_from(row.id)
        with self.assertRaises(sds.ScanDefinitionNotFound):
            self.run_from('1')
        self.assertEqual(self.jobs(), 0)

    def test_the_callback_declares_the_run_settings_into_the_scan_metadata(self):
        from models import db
        from services import manual_scan_callback_service as cb
        row = self.definition(options={'skip_dirs': ['vendor']}, extra_args=['--include-dev-deps'])
        job = self.run_from(row.id)

        class Importer:
            seen = []

            def reimport_scan(self, **kwargs):     # RUNSCAN-01: a repository job re-imports
                self.seen.append(scan_meta.with_declared({'tool_version': '0.74.0'}))
                return None

        importer = Importer()
        cb._import_payload(db.session, job, job.tasks[0], b'{}', 'r.json', 1, import_service=importer)
        self.assertEqual(importer.seen[-1], {'tool_version': '0.74.0', 'definition_name': 'trivy-strict',
                                             'definition_version': 3, 'excluded_paths': ['vendor'],
                                             'extra_args': ['--include-dev-deps']})
        job.config_snapshot = {key: value for key, value in job.config_snapshot.items()
                               if not key.startswith('definition_')}
        db.session.commit()
        cb._import_payload(db.session, job, job.tasks[0], b'{}', 'r.json', 1, import_service=importer)
        self.assertEqual(importer.seen[-1], {'tool_version': '0.74.0'})

    # -- schedules -------------------------------------------------------------------------------------------------

    def _record_import(self, environment, branch='release/current'):
        from models import db
        from models.native import NativeScanTool, NativeTest, NativeTestImport
        tool = db.session.query(NativeScanTool).filter_by(name='CI scanner').first()
        if tool is None:
            tool = NativeScanTool(name='CI scanner')
            db.session.add(tool)
            db.session.flush()
        test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, title='CI scan', branch_tag=branch)
        db.session.add(test)
        db.session.flush()
        db.session.add(NativeTestImport(test_id=test.id, created=datetime(2026, 9, 22, 10, 0), status='ok'))
        db.session.commit()

    def _schedule(self, definition, now):
        from models import db
        from models.manual_scan import ScanSchedule
        schedule = ScanSchedule(product_id=self.portfolio.id, project_id=self.project.id, enabled=True,
                                cadence='daily', local_time='10:30', timezone='Europe/Istanbul', scanners=['Semgrep'],
                                scope_paths=['ignored'], definition_id=definition.id,
                                next_run_at=now.replace(tzinfo=None) - timedelta(minutes=1))
        db.session.add(schedule)
        db.session.commit()
        return schedule.id

    def _run(self, now, **patch_kwargs):
        from models import db
        from services.scan_schedule_service import run_due_schedules
        with patch('services.scan_schedule_service.scm.prepare_and_enqueue', **patch_kwargs) as enqueue:
            summary = run_due_schedules(self.app, session=db.session, now=now)
        return summary, enqueue

    def test_a_schedule_runs_its_definitions_current_version_only_on_its_bound_environment(self):
        from models import db
        from models.native import NativeEnvironment
        second = NativeEnvironment(name='Second', product_id=self.project.id,
                                   source_code_management_uri='https://gitlab.example.com/secops/demo-service')
        db.session.add(second)
        db.session.commit()
        self._record_import(self.environment)
        self._record_import(second)
        row = self.definition(environment_id=second.id)
        now = datetime(2026, 9, 23, 8, 0, tzinfo=timezone.utc)
        self._schedule(row, now)
        summary, enqueue = self._run(now)
        self.assertEqual((summary['claimed'], summary['queued']), (1, 1))
        enqueue.assert_called_once()
        self.assertEqual(enqueue.call_args.args[1].id, second.id)
        self.assertEqual(enqueue.call_args.kwargs['definition'], row.id)
        self.assertNotIn('scanners', enqueue.call_args.kwargs)
        self.assertNotIn('scope_paths', enqueue.call_args.kwargs)

    def test_a_deleted_definition_turns_the_schedule_off_with_a_fixed_sentence(self):
        from models import db
        from models.dashboard import AuditLog
        from models.manual_scan import ScanSchedule
        self._record_import(self.environment)
        row = self.definition(deleted_at=datetime(2026, 9, 1), enabled=False)
        now = datetime(2026, 9, 23, 8, 0, tzinfo=timezone.utc)
        schedule_id = self._schedule(row, now)
        summary, enqueue = self._run(now)
        enqueue.assert_not_called()
        self.assertEqual((summary['claimed'], summary['skipped'], summary['queued']), (1, 1, 0))
        db.session.expire_all()
        schedule = db.session.get(ScanSchedule, schedule_id)
        self.assertFalse(schedule.enabled)
        self.assertEqual(schedule.last_error, sds.SCHEDULE_DEFINITION_DELETED % {'name': 'trivy-strict'})
        self.assertEqual(schedule.last_error_i18n[0]['msgid'], sds.SCHEDULE_DEFINITION_DELETED)
        self.assertNotIn('reference', schedule.last_error)
        audit = db.session.query(AuditLog).filter(AuditLog.action == 'scan_schedule_updated').one()
        self.assertEqual(audit.target_id, str(schedule_id))
        again, enqueue = self._run(now + timedelta(days=2))
        self.assertEqual(again['claimed'], 0)
        enqueue.assert_not_called()

    def test_a_turned_off_definition_skips_the_run_and_leaves_the_schedule_on(self):
        from models import db
        from models.manual_scan import ScanSchedule
        self._record_import(self.environment)
        row = self.definition(enabled=False)
        now = datetime(2026, 9, 23, 8, 0, tzinfo=timezone.utc)
        schedule_id = self._schedule(row, now)
        summary, enqueue = self._run(now)
        enqueue.assert_not_called()
        db.session.expire_all()
        schedule = db.session.get(ScanSchedule, schedule_id)
        self.assertTrue(schedule.enabled)
        self.assertEqual(schedule.last_error, sds.SCHEDULE_DEFINITION_DISABLED % {'name': 'trivy-strict'})

    def test_a_definition_refusal_at_enqueue_is_a_sentence_not_an_internal_error(self):
        from models import db
        from models.manual_scan import ScanSchedule
        self._record_import(self.environment)
        row = self.definition()
        now = datetime(2026, 9, 23, 8, 0, tzinfo=timezone.utc)
        schedule_id = self._schedule(row, now)
        refusal = sds.ScanDefinitionError(N_('%(flag)s is set by Sabotix and cannot be an extra argument.'),
                                          flag='--output')
        summary, _enqueue = self._run(now, side_effect=refusal)
        self.assertEqual((summary['skipped'], summary['failed']), (1, 0))
        db.session.expire_all()
        schedule = db.session.get(ScanSchedule, schedule_id)
        self.assertIn('--output is set by Sabotix', schedule.last_error)
        self.assertNotIn('reference', schedule.last_error)
        self.assertTrue(schedule.enabled)
