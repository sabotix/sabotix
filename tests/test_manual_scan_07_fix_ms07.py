"""Manual scan 07, fix of the security review (cloud/review-ms07, findings MS07-01 to MS07-11): what the review's own
tests (tests/test_review_ms07_*.py) do not pin, and the organizer's answers that go beyond them.

- the runner is told when a Job has the build sandbox, and then a missing resolve.json is a refusal (answer 5)
- a scope with manifests the sandbox cannot resolve (.NET, go.work) reads as incomplete, and the run is not refused
  (answer 6)
- the discovery limits write the manifests they leave out as refused modules, and not the ones a listed module reaches
- a stub path stays under its root even through a symbolic link
- the profile label is `build-registry-<id>`; a malformed id is no label
- the application masks every form of the registry credential in a stored scanner report, its file name and its
  imported findings (answer 2); a job without a registry credential is byte for byte what it was
"""
import base64
import json
import os
from urllib.parse import quote

import pytest

import services.k8s_scan_job_service as k8s
from services import scan_diagnostics_service as diagnostics
from tests import test_manual_scan_07_depcheck_reader as reader
from tests.test_manual_scan_07_build_sandbox_manifest import _containers, _manifest, _task
from tests.test_manual_scan_07_sandbox_entrypoint import sandbox
from tests.test_review_ms07_app_side import CREDENTIAL, _RegistryProfileBase


# ---------------------------------------------------------------------------------------------------------------------
# The runner is told that the Job has a sandbox (answer 5)

def _run_with_flag(tmp_path, *, flag):
    """run-scanner as the Job starts it, with or without the flag; the scanner itself is a recorder."""
    from unittest import mock
    started = []
    out = tmp_path / 'out'
    argv = ['--scanner', 'Dependency-Check', '--report-kind', 'dependency-check-json',
            '--report', str(out / 'report.json'), '--exit-file', str(out / 'exit'), '--meta-file', str(out / 'meta.json'),
            '--attempt', '1'] + (['--require-build-resolution'] if flag else []) + ['--', '--scan', '/build/deps']
    with mock.patch.object(reader.runner, 'run_scanner_process', lambda command: (started.append(command), (0, b''))[1]), \
            mock.patch.object(reader.runner, 'BUILD_RESOLVE_PATH', str(tmp_path / 'build' / 'resolve.json')):
        assert reader.runner.run_scanner(argv) == 0
    return int((out / 'exit').read_text()), json.loads((out / 'meta.json').read_text()), started


def test_a_sandbox_job_without_resolve_json_does_not_start_dependency_check(tmp_path):
    code, meta, started = _run_with_flag(tmp_path, flag=True)
    assert code == reader.runner.BUILD_UNRESOLVED == 79 and started == []
    assert 'left no resolve.json' in meta['error_tail'] and 'Dependency-Check was not started' in meta['error_tail']
    assert 'build_resolution_summary' not in meta


def test_a_sandbox_job_with_resolve_json_starts_as_before(tmp_path):
    reader._write(tmp_path, reader._document(reader._module('backend')))
    code, meta, started = _run_with_flag(tmp_path, flag=True)
    assert code == 0 and len(started) == 1
    assert meta['build_resolution_summary'] == {'resolved': 1, 'failed': 0}


def test_a_job_without_the_flag_is_what_it_always_was(tmp_path):
    code, meta, started = _run_with_flag(tmp_path, flag=False)
    assert code == 0 and len(started) == 1 and 'error_tail' not in meta


def test_the_manifest_gives_the_flag_to_the_dependency_check_container_only():
    manifest = _manifest(tasks=[_task(1, 'Dependency-Check'), _task(2, 'Trivy')])
    containers = _containers(manifest)
    depcheck = containers['scanner-depcheck']['args']
    assert '--require-build-resolution' in depcheck[:depcheck.index('--')]
    assert '--require-build-resolution' not in json.dumps(containers['scanner-trivy']['args'])
    assert '--require-build-resolution' not in json.dumps(containers['uploader']['args'])
    assert k8s.admission_violations(manifest, build_image=containers['build-sandbox']['image'],
                                    build_registry_secret='secops-build-registry-41-2') == []


# ---------------------------------------------------------------------------------------------------------------------
# A mixed scope (answer 6)

def _summary(*modules):
    return diagnostics.build_resolution_summary(json.dumps(reader._document(*modules)))


def test_a_mixed_scope_lists_what_the_sandbox_cannot_resolve_as_refused_modules():
    snapshot = {'build_required': [{'path': 'pom.xml', 'ecosystem': 'maven', 'profile': 'build-required'},
                                   {'path': 'src/App/App.csproj', 'ecosystem': 'nuget', 'profile': 'build-required'},
                                   {'path': 'go.work', 'ecosystem': 'go', 'profile': 'build-required'}]}
    summary = _summary(reader._module('.'))
    assert summary['complete'] is True
    merged = diagnostics.with_unresolvable_manifests(summary, snapshot)
    assert merged['complete'] is False and merged['readable'] is True
    # MS-07N: .NET projects are restored in the sandbox (for Trivy), so only `go.work` has no sandbox tool now.
    assert (merged['total'], merged['resolved'], merged['failed']) == (2, 1, 1)
    refused = [m for m in merged['modules'] if m['status'] == 'refused']
    assert [(m['path'], m['tool']) for m in refused] == [('go.work', 'go')]
    assert all(m['reason'].startswith('unsupported_ecosystem') for m in refused)
    assert summary['total'] == 1, 'the input summary is not changed'


def test_a_scope_with_maven_and_gradle_only_is_left_as_it_is():
    snapshot = {'build_required': [{'path': 'pom.xml', 'ecosystem': 'maven'},
                                   {'path': 'settings.gradle', 'ecosystem': 'gradle'}]}
    summary = _summary(reader._module('.'))
    assert diagnostics.with_unresolvable_manifests(summary, snapshot) is summary
    assert diagnostics.with_unresolvable_manifests(summary, None) is summary
    assert diagnostics.with_unresolvable_manifests(None, snapshot) is None
    unreadable = diagnostics.build_resolution_summary('not json')
    assert diagnostics.with_unresolvable_manifests(unreadable, {'build_required': [{'path': 'a.sln',
                                                                                    'ecosystem': 'nuget'}]}) is unreadable


# ---------------------------------------------------------------------------------------------------------------------
# The discovery limits and the stub paths

def _tree(root, paths, pom='<project/>'):
    for path in paths:
        directory = root / path
        directory.mkdir(parents=True, exist_ok=True)
        (directory / 'pom.xml').write_text(pom)


def test_manifests_past_the_count_limit_are_written_down(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, 'MAX_MANIFESTS', 3)
    _tree(tmp_path, ['a', 'b', 'c', 'd', 'e'])
    skipped = []
    found, _ = sandbox.discover(str(tmp_path), '.', 'auto', skipped)
    assert [path for _, path in found] == ['a', 'b', 'c']
    assert sorted(path for _, path, _ in skipped) == ['d', 'e']
    assert all('more than 3 manifests' in detail for _, _, detail in skipped)


def test_a_module_below_the_depth_limit_that_a_listed_parent_reaches_is_not_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, 'MAX_DEPTH', 1)
    _tree(tmp_path, ['top'], '<project><modules><module>x/y</module></modules></project>')
    _tree(tmp_path, ['top/x/y', 'other/p/q'])
    skipped = []
    found, _ = sandbox.discover(str(tmp_path), '.', 'auto', skipped)
    assert [path for _, path in found] == ['top']
    assert [path for _, path, _ in skipped] == ['other/p/q'], skipped


def test_no_limit_changes_a_small_tree(tmp_path):
    _tree(tmp_path, ['a', 'b/c'])
    skipped = []
    found, poms = sandbox.discover(str(tmp_path), '.', 'auto', skipped)
    assert skipped == [] and [path for _, path in found] == ['a', 'b/c'] and poms == ['a', 'b/c']


def test_a_stub_path_does_not_follow_a_symbolic_link_out_of_its_root(tmp_path):
    root, outside = tmp_path / 'deps', tmp_path / 'outside'
    root.mkdir()
    outside.mkdir()
    os.symlink(outside, root / 'org')
    assert sandbox.stub_path(str(root), 'org', 'lib', '1.0') is None
    (outside / 'lib' / '1.0').mkdir(parents=True)
    (outside / 'lib' / '1.0' / 'keep.jar').write_bytes(b'PK')
    sandbox.remove_sibling_stubs(str(root), [('org', 'lib', '1.0', 'jar', '')])
    assert (outside / 'lib' / '1.0' / 'keep.jar').exists()
    assert sandbox.stub_path(str(root), 'org', 'lib', '1.0') is None
    assert sandbox.stub_path(str(root), 'com.example', 'lib', '1.0') == str(root / 'com' / 'example' / 'lib' / '1.0')


@pytest.mark.parametrize('coordinate', ['.', '..', '.hidden', '-x', '+1', '', 'a b', 'a/b'])
def test_a_coordinate_that_does_not_start_with_a_letter_digit_or_underscore_gets_no_stub(tmp_path, coordinate):
    pom = tmp_path / 'pom.xml'
    template = ('<project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>{g}</groupId><artifactId>{a}</artifactId>'
                '<version>{v}</version></project>')
    for slot in range(3):
        values = ['org', 'lib', '1.0']
        values[slot] = coordinate
        pom.write_text(template.format(g=values[0], a=values[1], v=values[2]))
        assert sandbox.pom_coordinates(str(pom)) is None, (slot, coordinate)
    pom.write_text(template.format(g='org', a='_lib', v='1.0-SNAPSHOT'))
    assert sandbox.pom_coordinates(str(pom)) == ('org', '_lib', '1.0-SNAPSHOT', 'jar')


# ---------------------------------------------------------------------------------------------------------------------
# The profile label

@pytest.mark.parametrize('profile_id', [None, 0, -1, '7', 7.0, True, [], {}])
def test_a_malformed_profile_id_is_no_label(profile_id):
    assert k8s.registry_label({'id': profile_id, 'name': 'maven-central'}) is None


def test_the_label_is_the_id_and_never_the_name():
    assert k8s.registry_label({'id': 7, 'name': 'maven-central'}) == 'build-registry-7'
    assert k8s.registry_label({}) is None and k8s.registry_label(None) is None


# ---------------------------------------------------------------------------------------------------------------------
# What the application stores and imports (answer 2)

class EveryFormIsMaskedTestCase(_RegistryProfileBase):

    def _deliver(self, report, **extra):
        from models import db
        from services import manual_scan_callback_service as callback
        from services import scan_runner_service as runner
        job = self.enqueue(scanners=['Dependency-Check'])
        self.assertTrue(runner.dispatch_job(db.session, job, k8s_client=self.k8s)['dispatched'])
        task = job.tasks[0]
        token = self.transport.secret_data(f'mscan-callback-{job.id}-{job.attempt}')['token']
        answer = callback.ingest_report(db.session, job_id=job.id, task_id=task.id, raw_token=token,
                                        attempt=task.attempt, report_kind='depcheck_report',
                                        payload=json.dumps(report).encode(), exit_code='0',
                                        **dict({'filename': 'depcheck_report.json'}, **extra))
        return job, answer

    def _report(self, *hostile):
        with open('tests/fixtures/parsers/Dependency Check Scan/findings.json', encoding='utf-8') as handle:
            report = json.load(handle)
        if hostile:
            report['dependencies'][0]['filePath'] = '/build/deps/app/' + '/'.join(hostile) + '/lib-1.0.jar'
        return report

    def test_the_other_forms_of_the_credential_are_masked_in_the_stored_report_and_the_findings(self):
        from models import db
        from models.manual_scan import ManualScanReport
        from models.native import NativeFinding
        forms = [quote(CREDENTIAL, safe=''), base64.b64encode(CREDENTIAL.encode()).decode(),
                 base64.b64encode(f'ci-reader:{CREDENTIAL}'.encode()).decode()]
        job, answer = self._deliver(self._report(*forms))
        receipt = db.session.get(ManualScanReport, answer['receipt_id'])
        for form in forms + [CREDENTIAL]:
            self.assertNotIn(form, receipt.artifact_data)
            self.assertFalse([f for f in db.session.query(NativeFinding).all()
                              if form in json.dumps([f.file_path, f.component_name, f.title, f.description],
                                                    default=str)], form)
        self.assertIn('[REDACTED]', receipt.artifact_data)
        self.assertEqual(receipt.size_bytes, len(json.dumps(self._report(*forms)).encode()),
                         'the receipt keeps the size and the checksum of the bytes as sent')

    def test_the_file_name_is_masked_too(self):
        from models import db
        from models.manual_scan import ManualScanReport
        job, answer = self._deliver(self._report(), filename=f'{CREDENTIAL}.json')
        self.assertNotIn(CREDENTIAL, db.session.get(ManualScanReport, answer['receipt_id']).filename)

    def test_a_replay_of_the_same_bytes_is_still_a_replay(self):
        from models import db
        from services import manual_scan_callback_service as callback
        report = self._report(CREDENTIAL)
        job, first = self._deliver(report)
        task = job.tasks[0]
        token = self.transport.secret_data(f'mscan-callback-{job.id}-{job.attempt}')['token']
        again = callback.ingest_report(db.session, job_id=job.id, task_id=task.id, raw_token=token,
                                       attempt=task.attempt, report_kind='depcheck_report',
                                       filename='depcheck_report.json', payload=json.dumps(report).encode(),
                                       exit_code='0')
        self.assertEqual(again['import_id'], first['import_id'])
        self.assertEqual(again['receipt_id'], first['receipt_id'])


def test_a_job_without_a_credential_is_not_touched():
    from types import SimpleNamespace
    from services.scan_log_service import build_registry_secrets, mask_registry_credential
    job = SimpleNamespace(config_snapshot={'build_registry': {'auth_type': 'none', 'secret_setting_key': ''}})
    forms = build_registry_secrets(job, settings=object())
    assert forms == []
    data = b'{"a": "\xff\xfe"}'
    assert mask_registry_credential(forms, data) is data
    assert mask_registry_credential(forms, None) is None
