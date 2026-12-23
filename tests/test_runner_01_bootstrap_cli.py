"""RUNNER-01 part 2.3: `flask scan-runner create` (services/scan_runner_cli.py, services/scan_runner_bootstrap_service.py),
the runner image's Dockerfile and the Compose fragment (deploy/compose/runner.compose.yml).

- the command creates one instance runner and a 0600 token file whose content resolves through `resolve_runner_token`;
- a second run changes nothing (same runner, same token, no new audit row); with the file deleted, empty or holding a token
  that opens nothing, a new token is written, the old one stops resolving, and the reset audit row is written;
- the token is in no output and no log record; the audit actor is a system actor;
- an unusable directory gives the fixed sentence and creates nothing; a write that fails after the commit is repaired by
  the next run and leaves no temporary file;
- a name or tag the registry refuses gives the registry's sentence and exit 1; a name two runners share is refused unless
  the file holds the token of one of them; a deleted runner's name is free;
- the Compose fragment (checked as YAML, no Docker needed) mounts no Docker socket and no host path, publishes no port,
  names no `latest`, holds no token, and keeps the capabilities and limits the plan names; the Dockerfile keeps its user and
  entrypoint and copies the agent package.
"""
import logging
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

import yaml

from tests import pg_support

ROOT = Path(__file__).resolve().parent.parent
TOKEN = re.compile(r'srt_[0-9a-f]{40}')


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.text = []

    def emit(self, record):
        self.text.append(self.format(record))


class BootstrapBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True)
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.token_file = os.path.join(self.directory.name, 'token')
        self.capture = _Capture()
        logging.getLogger().addHandler(self.capture)
        self.addCleanup(logging.getLogger().removeHandler, self.capture)
        self.addCleanup(self.dispose)

    def dispose(self):
        from models import db
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()

    def create(self, *extra, name='compose-runner', path=None):
        args = ['scan-runner', 'create', '--name', name, '--token-file', path or self.token_file, *extra]
        result = self.app.test_cli_runner().invoke(args=args)
        # The token is in no output stream and no log record, whatever the run did.
        for stream in (result.output, result.stdout, result.stderr, '\n'.join(self.capture.text)):
            self.assertNotRegex(stream, TOKEN)
        return result

    def read_token(self):
        with open(self.token_file, encoding='ascii') as handle:
            return handle.read().strip()

    def runners(self, name=None):
        from models import db
        from models.manual_scan import ScanRunner
        with self.app.app_context():
            query = db.session.query(ScanRunner).order_by(ScanRunner.id)
            if name:
                query = query.filter(ScanRunner.name == name)
            return [(r.id, r.name, r.token_hash, list(r.tag_list), r.run_untagged, r.deleted_at) for r in query.all()]

    def audit(self, action=None):
        from models import db
        from models.dashboard import AuditLog
        with self.app.app_context():
            query = db.session.query(AuditLog).filter(AuditLog.action.like('scan_runner_%'))
            if action:
                query = query.filter(AuditLog.action == action)
            return [(a.action, a.actor_type, a.user_name, a.user_role, a.target_id, a.detail)
                    for a in query.order_by(AuditLog.id).all()]

    def resolves_to(self, raw):
        from services import scan_runner_registry as registry
        with self.app.app_context():
            runner = registry.resolve_runner_token(raw)
            return runner.id if runner is not None else None


class CreateTest(BootstrapBase):

    def test_creates_one_runner_and_a_0600_token_file_that_resolves(self):
        result = self.create('--tag', 'linux', '--tag', 'fast')
        self.assertEqual(result.exit_code, 0, result.output)
        runners = self.runners()
        self.assertEqual(len(runners), 1)
        runner_id, name, _hash, tags, run_untagged, deleted = runners[0]
        self.assertEqual((name, tags, run_untagged, deleted), ('compose-runner', ['linux', 'fast'], True, None))
        mode = stat.S_IMODE(os.stat(self.token_file).st_mode)
        self.assertEqual(mode, 0o600)
        raw = self.read_token()
        self.assertRegex(raw, r'^srt_[0-9a-f]{40}$')
        self.assertEqual(self.resolves_to(raw), runner_id)
        self.assertIn(f"created runner 'compose-runner' (id {runner_id})", result.stdout)
        self.assertEqual(os.listdir(self.directory.name), ['token'], 'no temporary file is left behind')

    def test_the_audit_row_names_a_system_actor_and_holds_no_token(self):
        self.create()
        rows = self.audit()
        self.assertEqual([row[0] for row in rows], ['scan_runner_created'])
        action, actor_type, user_name, user_role, target_id, detail = rows[0]
        self.assertEqual((actor_type, user_name, user_role), ('system', 'scan_runner_bootstrap', 'system'))
        self.assertNotRegex(detail, TOKEN)
        self.assertIn(self.read_token()[:12], detail)

    def test_a_second_run_changes_nothing(self):
        self.create()
        before = (self.runners(), self.read_token(), self.audit(), os.stat(self.token_file).st_mtime_ns)
        result = self.create()
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(result.stdout.startswith('unchanged:'), result.stdout)
        after = (self.runners(), self.read_token(), self.audit(), os.stat(self.token_file).st_mtime_ns)
        self.assertEqual(before, after)

    def test_a_deleted_token_file_gets_a_new_token_and_the_old_one_stops_resolving(self):
        self.create()
        old = self.read_token()
        runner_id = self.runners()[0][0]
        os.unlink(self.token_file)
        result = self.create()
        self.assertEqual(result.exit_code, 0, result.output)
        new = self.read_token()
        self.assertNotEqual(old, new)
        self.assertIsNone(self.resolves_to(old))
        self.assertEqual(self.resolves_to(new), runner_id)
        self.assertEqual(len(self.runners()), 1, 'the same runner, not a second one')
        self.assertEqual(stat.S_IMODE(os.stat(self.token_file).st_mode), 0o600)
        self.assertIn('has a new token', result.stdout)
        resets = self.audit('scan_runner_token_reset')
        self.assertEqual(len(resets), 1)
        self.assertEqual(resets[0][1:4], ('system', 'scan_runner_bootstrap', 'system'))
        self.assertEqual(str(runner_id), resets[0][4])
        self.assertEqual(len(self.audit('scan_runner_created')), 1)

    def test_an_empty_file_is_repaired_like_a_missing_one(self):
        self.create()
        old = self.read_token()
        Path(self.token_file).write_text('')
        self.create()
        self.assertNotEqual(old, self.read_token())
        self.assertEqual(self.resolves_to(self.read_token()), self.runners()[0][0])

    def test_a_file_holding_a_token_that_opens_nothing_is_repaired(self):
        self.create()
        runner_id = self.runners()[0][0]
        Path(self.token_file).write_text('srt_' + '0' * 40 + '\n')
        result = self.create()
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.resolves_to(self.read_token()), runner_id)
        self.assertEqual(len(self.audit('scan_runner_token_reset')), 1)

    def test_a_deleted_runner_of_that_name_is_not_reused(self):
        from models import db
        from models.manual_scan import ScanRunner
        from services import scan_runner_registry as registry
        from utils.audit import system_actor
        self.create()
        old = self.read_token()
        with self.app.app_context():
            registry.delete_runner(db.session.query(ScanRunner).one(), actor=system_actor('test'))
        result = self.create()
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(len(self.runners('compose-runner')), 2)
        self.assertNotEqual(old, self.read_token())
        self.assertEqual(self.resolves_to(self.read_token()), self.runners()[1][0])

    def test_no_scope_option_exists(self):
        result = self.create('--project', 'x')
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertEqual(self.runners(), [])

    # -- part 3.1: a runner that takes only tagged jobs (the Compose installation's DAST runner) ---------------------

    def test_no_run_untagged_creates_a_runner_that_takes_only_tagged_jobs(self):
        result = self.create('--tag', 'dast', '--no-run-untagged', name='compose-dast-runner')
        self.assertEqual(result.exit_code, 0, result.output)
        (_id, name, _hash, tags, run_untagged, deleted), = self.runners()
        self.assertEqual((name, tags, run_untagged, deleted), ('compose-dast-runner', ['dast'], False, None))
        self.assertIn('run untagged jobs: no', self.audit('scan_runner_created')[0][5])

    def test_the_default_still_takes_untagged_jobs(self):
        self.create('--run-untagged')
        self.assertTrue(self.runners()[0][4])

    def test_a_second_run_with_the_flag_changes_nothing(self):
        self.create('--tag', 'dast', '--no-run-untagged')
        before = (self.runners(), self.read_token(), self.audit(), os.stat(self.token_file).st_mtime_ns)
        result = self.create('--tag', 'dast', '--no-run-untagged')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(result.stdout.startswith('unchanged:'), result.stdout)
        self.assertEqual(before, (self.runners(), self.read_token(), self.audit(),
                                  os.stat(self.token_file).st_mtime_ns))

    def test_the_flag_never_changes_a_runner_that_exists(self):
        self.create()                                         # takes untagged jobs
        os.unlink(self.token_file)
        result = self.create('--tag', 'dast', '--no-run-untagged')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn('has a new token', result.stdout)
        (_id, _name, _hash, tags, run_untagged, _deleted), = self.runners()
        self.assertEqual((tags, run_untagged), ([], True), 'only the token is repaired, as before')
        self.assertEqual(self.audit('scan_runner_updated'), [])


class RefusalTest(BootstrapBase):

    def assert_nothing_made(self):
        self.assertEqual(self.runners(), [])
        self.assertEqual(self.audit(), [])
        self.assertFalse(os.path.exists(self.token_file))

    def test_a_missing_directory_gives_the_fixed_sentence_and_creates_nothing(self):
        from services import scan_runner_bootstrap_service as bootstrap
        result = self.create(path=os.path.join(self.directory.name, 'absent', 'token'))
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertEqual(result.stderr.strip(), bootstrap.MSG_DIRECTORY_UNUSABLE)
        self.assertEqual(self.runners(), [])
        self.assertEqual(self.audit(), [])

    def test_a_directory_that_is_a_file_gives_the_same_sentence(self):
        from services import scan_runner_bootstrap_service as bootstrap
        blocker = os.path.join(self.directory.name, 'blocker')
        Path(blocker).write_text('x')
        result = self.create(path=os.path.join(blocker, 'token'))
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(result.stderr.strip(), bootstrap.MSG_DIRECTORY_UNUSABLE)
        self.assertEqual(self.runners(), [])

    def test_a_token_path_that_is_a_directory_or_relative_is_refused(self):
        from services import scan_runner_bootstrap_service as bootstrap
        result = self.create(path=self.directory.name)
        self.assertEqual((result.exit_code, result.stderr.strip()), (1, bootstrap.MSG_PATH_IS_DIRECTORY))
        result = self.create(path='token')
        self.assertEqual((result.exit_code, result.stderr.strip()), (1, bootstrap.MSG_PATH_NOT_ABSOLUTE))
        self.assertEqual(self.runners(), [])

    def test_a_name_the_registry_refuses_gives_its_sentence(self):
        for name, sentence in (('  ', 'The runner name is required.'),
                               ('x' * 101, 'The runner name is at most 100 characters.'),
                               ('a\tb', 'The runner name has a control character.')):
            result = self.create(name=name)
            self.assertEqual(result.exit_code, 1, name)
            self.assertEqual(result.stderr.strip(), sentence)
        self.assert_nothing_made()

    def test_a_tag_the_registry_refuses_gives_its_sentence(self):
        result = self.create('--tag', 'Not A Tag')
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertEqual(
            result.stderr.strip(),
            'A tag is 1 to 32 characters: lowercase letters, digits, "_" and "-", starting with a letter or digit.')
        self.assert_nothing_made()

    def test_two_runners_with_the_name_are_refused_when_the_file_names_neither(self):
        from services import scan_runner_bootstrap_service as bootstrap
        from services import scan_runner_registry as registry
        from utils.audit import system_actor
        with self.app.app_context():
            registry.create_runner(name='compose-runner', actor=system_actor('test'))
            registry.create_runner(name='compose-runner', actor=system_actor('test'))
        before = (self.runners(), self.audit())
        result = self.create()
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertEqual(result.stderr.strip(), bootstrap.MSG_DUPLICATE_NAME)
        self.assertEqual((self.runners(), self.audit()), before)
        self.assertFalse(os.path.exists(self.token_file))

    def test_two_runners_with_the_name_are_fine_when_the_file_holds_one_of_their_tokens(self):
        from services import scan_runner_registry as registry
        from utils.audit import system_actor
        with self.app.app_context():
            registry.create_runner(name='compose-runner', actor=system_actor('test'))
            _runner, raw = registry.create_runner(name='compose-runner', actor=system_actor('test'))
        Path(self.token_file).write_text(raw + '\n')
        before = (self.runners(), self.audit())
        result = self.create()
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(result.stdout.startswith('unchanged:'))
        self.assertEqual((self.runners(), self.audit()), before)

    def test_a_write_that_fails_after_the_commit_is_repaired_by_the_next_run(self):
        from services import scan_runner_bootstrap_service as bootstrap
        with mock.patch('services.scan_runner_bootstrap_service.os.replace', side_effect=OSError('disk')):
            result = self.create()
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertEqual(result.stderr.strip(), bootstrap.MSG_WRITE_FAILED)
        self.assertEqual(len(self.runners()), 1, 'the runner was committed')
        self.assertEqual(os.listdir(self.directory.name), [], 'no token file and no temporary file')
        result = self.create()
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(len(self.runners()), 1)
        self.assertEqual(self.resolves_to(self.read_token()), self.runners()[0][0])
        self.assertEqual(len(self.audit('scan_runner_token_reset')), 1)

    def test_an_unexpected_failure_prints_a_reference_and_never_the_exception_text(self):
        with mock.patch('services.scan_runner_registry.create_runner', side_effect=RuntimeError('secret-detail')):
            result = self.create()
        self.assertEqual(result.exit_code, 3, result.output)
        self.assertRegex(result.stderr, r'^The runner could not be created \(correlation ID: [0-9a-f]{12}\)\.$')
        self.assertNotIn('secret-detail', result.output)
        self.assertEqual(os.listdir(self.directory.name), [])


_WHOLE = object()
#: Part 3.1: the services of the profile `dast`.
DAST_SERVICES = {'runner-tools', 'runner-dast-home', 'runner-dast-init', 'runner-dast'}


def _in_process():
    """The runner's in-process executor module (its defaults name the directories the Compose file must provide),
    imported from scan-runner/ as the runner tests do."""
    import importlib
    from tests.runner_01_agent_support import AGENT  # noqa: F401  (imports the runner_agent package)
    return importlib.import_module('runner_agent.executors.in_process')


class EnableScansTest(BootstrapBase):
    """`--enable-scans NAMES` (COMPOSE-01 K5): scanning is switched on in the call that creates the runner, and only there."""

    KEYS = ('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_SCANNERS')

    def setUp(self):
        super().setUp()
        # What migration 108 seeds: both keys as database rows, which beat the environment.
        self.write('false', 'Trivy')

    def write(self, enabled, scanners):
        from models import SystemSetting, db
        with self.app.app_context():
            for key, value in zip(self.KEYS, (enabled, scanners)):
                row = db.session.get(SystemSetting, key)
                if row is None:
                    db.session.add(SystemSetting(key=key, value=value, is_secret=False))
                else:
                    row.value = value
            db.session.commit()

    def values(self):
        from models import SystemSetting, db
        with self.app.app_context():
            return tuple((db.session.get(SystemSetting, key) or SystemSetting(key=key, value=None)).value
                         for key in self.KEYS)

    def settings_audit(self):
        from models import db
        from models.dashboard import AuditLog
        with self.app.app_context():
            rows = db.session.query(AuditLog).filter(AuditLog.action == 'settings_update').order_by(AuditLog.id).all()
            return [(a.actor_type, a.user_name, a.target_type, a.detail) for a in rows]

    def test_creating_the_runner_with_the_option_switches_scanning_on_and_says_so_once(self):
        result = self.create('--enable-scans', 'Trivy,Semgrep,Gitleaks')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.values(), ('true', 'Trivy,Semgrep,Gitleaks'))
        self.assertEqual(len(self.runners()), 1)
        lines = result.stdout.strip().splitlines()
        self.assertEqual(len(lines), 2, result.stdout)
        self.assertTrue(lines[0].startswith("created runner 'compose-runner'"))
        self.assertEqual(lines[1], 'scans are on: MANUAL_SCAN_ENABLED is true and MANUAL_SCAN_SCANNERS is '
                                   'Trivy,Semgrep,Gitleaks')

    def test_the_settings_audit_row_is_a_system_actor_row_that_names_both_keys_and_commits_with_the_runner(self):
        self.create('--enable-scans', 'Trivy,Semgrep')
        rows = self.settings_audit()
        self.assertEqual(len(rows), 1)
        actor_type, user_name, target_type, detail = rows[0]
        self.assertEqual((actor_type, user_name, target_type), ('system', 'scan_runner_bootstrap', 'system_setting'))
        self.assertIn('MANUAL_SCAN_ENABLED: false → true', detail)
        self.assertIn('MANUAL_SCAN_SCANNERS: Trivy → Trivy,Semgrep', detail)
        self.assertEqual([row[0] for row in self.audit()], ['scan_runner_created'])
        self.assertNotRegex(detail, TOKEN)

    def test_names_are_matched_without_regard_to_case_and_written_in_the_applications_spelling(self):
        result = self.create('--enable-scans', ' trivy , SEMGREP,trivy,')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.values(), ('true', 'Trivy,Semgrep'))

    def test_creating_the_runner_without_the_option_leaves_both_settings_alone_and_says_nothing_about_scans(self):
        result = self.create()
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.values(), ('false', 'Trivy'))
        self.assertEqual(self.settings_audit(), [])
        self.assertNotIn('scans', result.stdout)

    def test_a_second_call_with_the_option_changes_nothing_even_after_an_administrator_switched_scans_off(self):
        self.create('--enable-scans', 'Trivy,Semgrep,Gitleaks')
        self.write('false', 'Trivy')                     # the administrator's later choice, on the Settings page
        before = (self.values(), self.settings_audit(), self.runners(), self.read_token(), self.audit())
        result = self.create('--enable-scans', 'Trivy,Semgrep,Gitleaks')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(result.stdout.startswith('unchanged:'), result.stdout)
        self.assertNotIn('scans', result.stdout)
        self.assertEqual(before, (self.values(), self.settings_audit(), self.runners(), self.read_token(), self.audit()))

    def test_a_token_reset_call_with_the_option_does_nothing_about_scans_either(self):
        self.create('--enable-scans', 'Trivy,Semgrep,Gitleaks')
        self.write('false', 'Trivy')
        os.unlink(self.token_file)
        result = self.create('--enable-scans', 'Trivy,Semgrep,Gitleaks')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn('has a new token', result.stdout)
        self.assertNotIn('scans', result.stdout.replace('has a new token', ''))
        self.assertEqual(self.values(), ('false', 'Trivy'))
        self.assertEqual(len(self.settings_audit()), 1, 'only the creating call wrote a settings row')

    def test_an_unknown_scanner_fails_before_anything_is_written(self):
        result = self.create('--enable-scans', 'Trivy,Nessus')
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn('Not a scanner this application knows: Nessus.', result.stderr)
        self.assertEqual(self.runners(), [])
        self.assertFalse(os.path.exists(self.token_file))
        self.assertEqual(self.values(), ('false', 'Trivy'))
        self.assertEqual(self.settings_audit(), [])
        self.assertEqual(self.audit(), [])

    def test_an_unknown_scanner_is_refused_in_a_later_call_too_and_changes_nothing(self):
        self.create()
        before = (self.values(), self.runners(), self.read_token())
        result = self.create('--enable-scans', 'Nessus')
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertEqual(before, (self.values(), self.runners(), self.read_token()))

    def test_an_empty_list_is_refused(self):
        for value in ('', ' , '):
            result = self.create('--enable-scans', value)
            self.assertEqual(result.exit_code, 1, result.output)
            self.assertIn('Name at least one scanner after --enable-scans.', result.stderr)
        self.assertEqual(self.runners(), [])

    def test_a_failure_while_the_settings_are_staged_rolls_the_runner_back_with_them(self):
        from services import scan_runner_bootstrap_service as bootstrap
        with mock.patch.object(bootstrap, '_stage_scans_on', side_effect=RuntimeError('boom')):
            result = self.create('--enable-scans', 'Trivy')
        self.assertEqual(result.exit_code, 3, result.output)
        self.assertEqual(self.runners(), [])
        self.assertEqual(self.values(), ('false', 'Trivy'))
        self.assertEqual(self.audit(), [])
        self.assertFalse(os.path.exists(self.token_file))

    def test_the_known_scanners_are_the_ones_the_report_callback_accepts(self):
        from services import manual_scan_service as ms
        from services import scan_runner_bootstrap_service as bootstrap
        self.assertEqual(bootstrap.checked_scanners(','.join(ms.REPORT_KINDS_BY_SCANNER)),
                         tuple(ms.REPORT_KINDS_BY_SCANNER))


class AddScansTest(BootstrapBase):
    """`--add-scans NAMES` (COMPOSE-01 K6): the DAST runner of a Compose installation appends ZAP to the scanner list in the
    call that creates it, and only there; MANUAL_SCAN_ENABLED is never touched."""

    KEYS = EnableScansTest.KEYS
    write = EnableScansTest.write
    values = EnableScansTest.values
    settings_audit = EnableScansTest.settings_audit

    def setUp(self):
        super().setUp()
        # What `runner-init` wrote on the first start (`--enable-scans`).
        self.write('true', 'Trivy,Semgrep,Gitleaks')

    def create_dast(self, *extra):
        return self.create('--tag', 'dast', '--no-run-untagged', *extra, name='compose-dast-runner')

    def test_creating_the_runner_appends_the_missing_names_and_says_so_once(self):
        result = self.create_dast('--add-scans', 'ZAP')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.values(), ('true', 'Trivy,Semgrep,Gitleaks,ZAP'))
        lines = result.stdout.strip().splitlines()
        self.assertEqual(len(lines), 2, result.stdout)
        self.assertTrue(lines[0].startswith("created runner 'compose-dast-runner'"))
        self.assertEqual(lines[1], 'scanners added: ZAP; MANUAL_SCAN_SCANNERS is Trivy,Semgrep,Gitleaks,ZAP')
        self.assertEqual(self.runners()[0][3:5], (['dast'], False))

    def test_the_audit_row_names_the_option_and_only_the_scanner_key(self):
        self.create_dast('--add-scans', 'zap')
        rows = self.settings_audit()
        self.assertEqual(len(rows), 1)
        actor_type, user_name, target_type, detail = rows[0]
        self.assertEqual((actor_type, user_name, target_type), ('system', 'scan_runner_bootstrap', 'system_setting'))
        self.assertIn('MANUAL_SCAN_SCANNERS: Trivy,Semgrep,Gitleaks → Trivy,Semgrep,Gitleaks,ZAP', detail)
        self.assertIn('--add-scans', detail)
        self.assertNotIn('MANUAL_SCAN_ENABLED', detail)
        self.assertNotRegex(detail, TOKEN)

    def test_scanning_switched_off_stays_off(self):
        self.write('false', 'Trivy,Grype')
        result = self.create_dast('--add-scans', 'ZAP')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.values(), ('false', 'Trivy,Grype,ZAP'))

    def test_a_list_that_holds_the_names_is_left_alone_and_no_audit_row_is_written(self):
        self.write('true', 'Trivy,ZAP')
        result = self.create_dast('--add-scans', 'ZAP')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.values(), ('true', 'Trivy,ZAP'))
        self.assertEqual(self.settings_audit(), [])
        self.assertNotIn('scanners added', result.stdout)
        self.assertEqual(len(self.runners()), 1)

    def test_an_empty_value_is_read_as_the_applications_default(self):
        self.write('true', '')
        self.create_dast('--add-scans', 'ZAP')
        self.assertEqual(self.values(), ('true', 'Trivy,ZAP'))

    def test_a_later_call_never_adds_again_after_an_administrator_removed_the_name(self):
        self.create_dast('--add-scans', 'ZAP')
        self.write('true', 'Trivy,Semgrep')                 # the administrator's later choice
        before = (self.values(), self.settings_audit(), self.runners(), self.read_token(), self.audit())
        result = self.create_dast('--add-scans', 'ZAP')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(result.stdout.startswith('unchanged:'), result.stdout)
        self.assertEqual(before, (self.values(), self.settings_audit(), self.runners(), self.read_token(), self.audit()))
        os.unlink(self.token_file)
        result = self.create_dast('--add-scans', 'ZAP')
        self.assertIn('has a new token', result.stdout)
        self.assertEqual(self.values(), ('true', 'Trivy,Semgrep'))

    def test_the_two_options_together_are_refused_before_anything_is_written(self):
        result = self.create_dast('--add-scans', 'ZAP', '--enable-scans', 'Trivy')
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn('Give --enable-scans or --add-scans, not both. Nothing was changed.', result.stderr)
        self.assertEqual(self.runners(), [])
        self.assertFalse(os.path.exists(self.token_file))

    def test_an_unknown_or_empty_name_is_refused(self):
        result = self.create_dast('--add-scans', 'ZAP,Nessus')
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn('Not a scanner this application knows: Nessus.', result.stderr)
        result = self.create_dast('--add-scans', ' , ')
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn('Name at least one scanner after --add-scans.', result.stderr)
        self.assertEqual(self.runners(), [])
        self.assertEqual(self.values(), ('true', 'Trivy,Semgrep,Gitleaks'))

    def test_a_failure_while_the_list_is_staged_rolls_the_runner_back_with_it(self):
        from services import scan_runner_bootstrap_service as bootstrap
        with mock.patch.object(bootstrap, '_stage_scans_added', side_effect=RuntimeError('boom')):
            result = self.create_dast('--add-scans', 'ZAP')
        self.assertEqual(result.exit_code, 3, result.output)
        self.assertEqual(self.runners(), [])
        self.assertEqual(self.values(), ('true', 'Trivy,Semgrep,Gitleaks'))
        self.assertFalse(os.path.exists(self.token_file))


class ComposeFragmentTest(unittest.TestCase):
    """The fragment is checked as YAML (PyYAML is a project dependency); Docker is not needed."""

    path = ROOT / 'deploy' / 'compose' / 'runner.compose.yml'

    @classmethod
    def setUpClass(cls):
        cls.text = cls.path.read_text(encoding='utf-8')
        cls.doc = yaml.safe_load(cls.text)

    def strings(self, node=_WHOLE):
        # A sentinel, not None: an empty YAML mapping value (a volume with no options) is None.
        node = self.doc if node is _WHOLE else node
        if isinstance(node, str):
            yield node
        elif isinstance(node, dict):
            for key, value in node.items():
                yield str(key)
                yield from self.strings(value)
        elif isinstance(node, list):
            for value in node:
                yield from self.strings(value)

    def test_the_services_exist(self):
        # `scanner-data-updater` (part 2.4) runs only under the profile `feed`; the four DAST services (part 3.1) only
        # under `dast`, so no ZAP image is pulled without it.
        self.assertEqual(set(self.doc['services']), {'runner', 'runner-init', 'scanner-data-updater'} | DAST_SERVICES)
        for name in ('runner', 'runner-init'):
            self.assertNotIn('profiles', self.doc['services'][name], name)
        self.assertEqual(self.doc['services']['scanner-data-updater']['profiles'], ['feed'])
        for name in DAST_SERVICES:
            self.assertEqual(self.doc['services'][name]['profiles'], ['dast'], name)
        zap = [name for name, service in self.doc['services'].items() if 'zaproxy' in service['image']]
        self.assertEqual(set(zap), {'runner-dast', 'runner-dast-home'})

    def test_no_docker_socket_no_host_path_no_published_port(self):
        for name, service in self.doc['services'].items():
            self.assertNotIn('ports', service, name)
            self.assertNotIn('privileged', service, name)
            self.assertNotIn('devices', service, name)
            self.assertNotIn(service.get('network_mode'), ('host',), name)
            for volume in service.get('volumes', []):
                source = volume.split(':')[0] if isinstance(volume, str) else volume.get('source', '')
                self.assertFalse(source.startswith(('/', '.', '~')), f'{name}: a host path: {volume}')
                self.assertIn(source, ('runner-secrets', 'runner-data', 'runner-tools', 'zap-home-seed',
                                       'runner-dast-secrets'), name)
                self.assertIn(source, self.doc['volumes'])
            # A copy service has no network at all (`network_mode: none`); every other one names its networks.
            if service.get('network_mode') != 'none':
                for network in service['networks']:
                    self.assertIn(network, self.doc['networks'])
        self.assertFalse([s for s in self.strings() if 'docker.sock' in s or 'docker_host' in s.lower()])

    def test_images_are_required_variables_and_none_is_latest(self):
        for name, service in self.doc['services'].items():
            image = service['image']
            if name in ('runner-dast', 'runner-dast-home'):
                # The ZAP image is pinned in the file itself, by digest (design 7.2).
                self.assertRegex(image, r'^ghcr\.io/zaproxy/zaproxy:[0-9.]+@sha256:[0-9a-f]{64}$', name)
                continue
            self.assertRegex(image, r'^\$\{[A-Z_]+:\?[^}]+\}$', f'{name}: no default, so no floating tag')
        self.assertFalse([s for s in self.strings() if re.search(r'latest', s, re.I)])

    def test_no_token_or_secret_literal(self):
        self.assertNotRegex(self.text, r'srt_[0-9a-f]')
        self.assertNotRegex(self.text, r'(?i)(password|secret_key|api[_-]?key)\s*[:=]')
        for service in self.doc['services'].values():
            for key, value in (service.get('environment') or {}).items():
                self.assertNotIn(key, ('SCAN_RUNNER_TOKEN', 'DATABASE_URL'), 'the token is a file, the database is the includer\'s')
                self.assertNotRegex(str(value), r'^srt_')
        runner = self.doc['services']['runner']
        self.assertEqual(runner['environment']['SCAN_RUNNER_TOKEN_FILE'], '/run/runner-secrets/token')

    def test_the_runner_service_has_what_the_plan_names(self):
        runner = self.doc['services']['runner']
        self.assertEqual(runner['user'], '0')
        self.assertEqual(runner['command'], ['run'])
        self.assertEqual(runner['cap_drop'], ['ALL'])
        self.assertEqual(sorted(runner['cap_add']), sorted(['SETUID', 'SETGID', 'KILL', 'CHOWN', 'DAC_OVERRIDE']))
        self.assertIn('no-new-privileges:true', runner['security_opt'])
        self.assertTrue(runner['read_only'])
        # The two work directories, and the two credential roots of the in-process executor (each job's credential
        # files are written under them; read-only root file system).
        self.assertEqual(sorted(t.split(':')[0] for t in runner['tmpfs']),
                         ['/etc/image-registry', '/tmp', '/var/run/secrets', '/workspace'])
        self.assertEqual(runner['mem_limit'], '4g')
        self.assertEqual(runner['volumes'], ['runner-secrets:/run/runner-secrets:ro',
                                             'runner-data:/var/lib/scan-runner/data'])
        self.assertEqual(runner['networks'], ['runner'])
        self.assertEqual(runner['restart'], 'unless-stopped')
        self.assertEqual(runner['depends_on']['runner-init']['condition'], 'service_completed_successfully')
        self.assertEqual(runner['environment']['SCAN_RUNNER_EXECUTOR'], 'in-process')

    def test_the_runner_keeps_its_scanner_data_in_a_volume_of_its_own(self):
        runner = self.doc['services']['runner']
        self.assertEqual(runner['environment']['SCAN_RUNNER_SCANNER_DATA'], 'cache')
        data_dir = runner['environment']['SCAN_RUNNER_DATA_DIR']
        self.assertIn(f'runner-data:{data_dir}', runner['volumes'])
        self.assertIn('runner-data', self.doc['volumes'])
        # Not on a work directory (the executor refuses it) and not read-only: the runner refreshes it.
        for mount in runner['tmpfs']:
            self.assertFalse(data_dir.startswith(mount.split(':')[0] + '/'), mount)
        self.assertNotIn(':ro', [v for v in runner['volumes'] if v.startswith('runner-data:')][0])

    def test_the_scanner_data_updater_is_the_feed_profiles_one_writer_with_its_secrets_as_files(self):
        updater = self.doc['services']['scanner-data-updater']
        runner = self.doc['services']['runner']
        self.assertEqual(updater['command'][0], 'scanner-data-update')
        arguments = updater['command']
        self.assertIn('--volume=' + runner['environment']['SCAN_RUNNER_DATA_DIR'], arguments)
        self.assertTrue(any(a.startswith('--every=') for a in arguments))
        # The key files come from the includer's variables; unset, the option stays empty and the command refuses.
        self.assertIn('--licence-key-file=${FEED_LICENCE_KEY_FILE:+/run/secrets/feed-licence-key}', arguments)
        self.assertIn('--feed-public-key=${FEED_PUBLIC_KEY_FILE:+/run/secrets/feed-public-key}', arguments)
        self.assertEqual(sorted(updater['secrets']), ['feed-licence-key', 'feed-public-key'])
        self.assertEqual(sorted(self.doc['secrets']), ['feed-licence-key', 'feed-public-key'])
        self.assertEqual(updater['volumes'], [f'runner-data:{runner["environment"]["SCAN_RUNNER_DATA_DIR"]}'])
        self.assertEqual(updater['cap_drop'], ['ALL'])
        self.assertNotIn('cap_add', updater)
        self.assertTrue(updater['read_only'])
        self.assertEqual(updater['networks'], ['runner'])
        # The licence key is never a variable of this service, and the runner never sees the key files.
        self.assertFalse([k for k in updater.get('environment', {}) if 'KEY' in k])
        self.assertNotIn('secrets', runner)

    def test_the_init_service_runs_the_command_and_writes_where_the_runner_reads(self):
        init = self.doc['services']['runner-init']
        self.assertEqual(init['entrypoint'][:5], ['flask', '--app', 'app', 'scan-runner', 'create'])
        arguments = init['entrypoint']
        token_file = arguments[arguments.index('--token-file') + 1]
        self.assertEqual(token_file, self.doc['services']['runner']['environment']['SCAN_RUNNER_TOKEN_FILE'])
        self.assertNotIn('--tag', arguments)
        self.assertEqual(init['restart'], 'no')
        self.assertEqual(init['cap_drop'], ['ALL'])
        self.assertNotIn('cap_add', init)
        self.assertEqual(init['networks'], ['backend'])
        self.assertEqual(init['volumes'], ['runner-secrets:/run/runner-secrets'])

    def test_the_runner_is_not_on_the_backend_network(self):
        self.assertNotIn('backend', self.doc['services']['runner']['networks'])

    # -- part 3.1: the DAST runner (profile `dast`) -------------------------------------------------------------------

    def test_the_dast_runner_runs_the_agent_with_the_zap_images_python_and_the_runners_limits(self):
        dast = self.doc['services']['runner-dast']
        runner = self.doc['services']['runner']
        self.assertEqual(dast['entrypoint'], ['/usr/bin/python3', '-I', '/opt/scan-runner/runner.py'])
        self.assertEqual(dast['command'], ['run'])
        self.assertEqual(dast['user'], '0')
        for key in ('cap_drop', 'security_opt', 'read_only', 'init', 'restart', 'stop_grace_period'):
            self.assertEqual(dast[key], runner[key], key)
        self.assertEqual(sorted(dast['cap_add']), sorted(runner['cap_add']))
        self.assertEqual(dast['mem_limit'], dast['memswap_limit'])
        self.assertEqual(dast['networks'], ['runner'])
        self.assertEqual(dast['environment']['SCAN_RUNNER_EXECUTOR'], 'in-process')
        self.assertEqual(dast['environment']['SCAN_RUNNER_TOKEN_FILE'], '/run/runner-secrets/token')
        self.assertNotIn('SCAN_RUNNER_SCANNER_DATA', dast['environment'])     # ZAP keeps no scanner database

    def test_the_dast_runner_has_zaps_work_directories_and_its_file_roots_as_tmpfs(self):
        in_process = _in_process()
        dast = self.doc['services']['runner-dast']
        mounts = {entry.split(':')[0] for entry in dast['tmpfs']}
        self.assertEqual(mounts, {in_process.DEFAULT_WORKSPACE_DIR, in_process.DEFAULT_TMP_DIR,
                                  in_process.DEFAULT_ZAP_WORK_DIR, in_process.DEFAULT_ZAP_HOME_DIR,
                                  in_process.DEFAULT_CREDENTIAL_ROOTS[0], *in_process.DEFAULT_FILE_ROOTS})

    def test_the_dast_runner_reads_the_commands_and_the_home_copy_read_only_and_its_own_token(self):
        in_process = _in_process()
        dast = self.doc['services']['runner-dast']
        self.assertEqual(sorted(dast['volumes']), sorted([
            f'runner-tools:{in_process.DEFAULT_COMMANDS_DIR}:ro',
            f'zap-home-seed:{in_process.DEFAULT_ZAP_HOME_SEED_DIR}:ro',
            'runner-dast-secrets:/run/runner-secrets:ro']))
        for name in ('runner-tools', 'runner-dast-home', 'runner-dast-init'):
            self.assertEqual(dast['depends_on'][name]['condition'], 'service_completed_successfully', name)
        # The repository runner never sees the DAST runner's token, and the other way round.
        self.assertFalse([v for v in self.doc['services']['runner']['volumes'] if v.startswith('runner-dast-secrets')])

    def test_the_dast_init_creates_a_tagged_runner_that_takes_no_untagged_job(self):
        init = self.doc['services']['runner-dast-init']
        arguments = init['entrypoint']
        self.assertEqual(arguments[:5], ['flask', '--app', 'app', 'scan-runner', 'create'])
        self.assertEqual(arguments[arguments.index('--tag') + 1], 'dast')
        self.assertIn('--no-run-untagged', arguments)
        self.assertEqual(arguments[arguments.index('--token-file') + 1],
                         self.doc['services']['runner-dast']['environment']['SCAN_RUNNER_TOKEN_FILE'])
        self.assertEqual(init['volumes'], ['runner-dast-secrets:/run/runner-secrets'])
        self.assertEqual(init['networks'], ['backend'])
        self.assertEqual(init['cap_drop'], ['ALL'])
        self.assertNotIn('cap_add', init)

    def test_the_copy_services_have_no_network_and_copy_what_the_dast_runner_runs(self):
        in_process = _in_process()
        tools = self.doc['services']['runner-tools']
        home = self.doc['services']['runner-dast-home']
        for service in (tools, home):
            self.assertEqual(service['network_mode'], 'none')
            self.assertNotIn('networks', service)
            self.assertEqual(service['restart'], 'no')
            self.assertEqual(service['cap_drop'], ['ALL'])
            self.assertTrue(service['read_only'])
        self.assertNotIn('cap_add', tools)
        self.assertEqual(home['cap_add'], ['DAC_READ_SEARCH'])
        script = tools['entrypoint'][2]
        for name in ('runner.py', 'run-scanner', 'upload-report', 'runner_agent'):
            self.assertIn(f'{in_process.DEFAULT_COMMANDS_DIR}/{name} ', script, name)
        self.assertEqual(tools['volumes'], ['runner-tools:/runner-tools'])
        self.assertIn(f'{in_process.DEFAULT_ZAP_HOME_DIR}/.ZAP {in_process.DEFAULT_ZAP_HOME_DIR}/.ZAP_D',
                      home['entrypoint'][2])
        self.assertEqual(home['volumes'], ['zap-home-seed:/zap-home-seed'])


class DockerfileTest(unittest.TestCase):

    text = (ROOT / 'scan-runner' / 'Dockerfile').read_text(encoding='utf-8')

    def test_the_job_path_keeps_its_user_and_entrypoint(self):
        self.assertEqual(re.findall(r'^USER (.+)$', self.text, re.M), ['65532:65532'])
        self.assertEqual(re.findall(r'^ENTRYPOINT (.+)$', self.text, re.M), ['["/opt/scan-runner/runner.py"]'])
        self.assertEqual(re.findall(r'^WORKDIR (.+)$', self.text, re.M), ['/workspace'])

    def test_the_agent_package_is_copied_next_to_runner_py(self):
        self.assertIn('COPY runner_agent/ /opt/scan-runner/runner_agent/\n', self.text)
        self.assertTrue((ROOT / 'scan-runner' / 'runner_agent' / 'cli.py').is_file())
        self.assertLess(self.text.index('COPY runner_agent/'), self.text.index('chown -R 65532:65532 /opt/scan-runner'))

    def test_the_version_variables_the_agent_reports_are_set_from_build_arguments(self):
        source = (ROOT / 'scan-runner' / 'runner_agent' / 'cli.py').read_text(encoding='utf-8')
        names = re.findall(r"^ENV_(?:VERSION|REVISION) = '([A-Z_]+)'$", source, re.M)
        self.assertEqual(names, ['SCAN_RUNNER_VERSION', 'SCAN_RUNNER_REVISION'])
        for name in names:
            self.assertRegex(self.text, rf'{name}=\$\{{IMAGE_(RELEASE|REVISION)\}}')


if __name__ == '__main__':
    unittest.main()
