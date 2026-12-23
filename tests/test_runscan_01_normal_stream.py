"""RUNSCAN-01: a repository run scan follows the normal scan stream lifecycle.

Plan: internal plan (RUNSCAN-01), owner decisions internal plan
("normal bir scan streamden farklı olmamalı runscan"; K1: Gitleaks too). Every scanner's report re-imports into the
stream `Manual Scan (<scanner>)` / `manual-scan`; `close_old_findings` is true only for a whole-repository job and task
whose scanner did not fail, that was not cancelled or timed out and is not incomplete
(`manual_scan_callback_service.repository_closes_old_findings`). The import's own rules (complete report, newest run,
declared class scope) are relied on, not rewritten, and checked here for run scans.

Acceptance (plan letters): (a) a whole-repository run closes an unseen finding of an earlier run on another commit,
with the observation a plain re-import writes; (b) a scoped run closes nothing; (c) a failed, timed-out, cancelled or
incomplete run closes nothing; (d) a Trivy vulnerability run does not close a licence finding; (e) an older job's late
report does not close what a newer run left open; (f) the trigger (form, API, schedule) makes no difference; (g) a
closed finding seen again is reopened; (h) a callback retry is idempotent; (i) Gitleaks (and Semgrep) close like Trivy.

Written for the consolidated run, e.g.
`vm_pytest.sh --guard-lite <wt> <label> tests/test_runscan_01_normal_stream.py -q -n 2`.
"""

import hashlib
import io
import json
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ManualScanJob, ManualScanReport, ManualScanTask
from models.native import (
    NativeEnvironment, NativeFinding, NativeFindingObservation, NativeScanComponent, NativeTest, NativeTestImport,
)
from services import k8s_scan_job_service as k8s
from services import manual_scan_callback_service as callback
from services import manual_scan_service as ms
from tests.manual_scan_test_utils import TRIVY_SHA, ManualScanTestBase

OTHER_SHA = 'b' * 40

FOLLOW = ('CVE-2026-111755', 'follow-redirects', '1.16.0')
LODASH = ('CVE-2021-4242', 'lodash', '1.0.0')


def trivy(*vulns, licence=False, packages=()):
    """A Trivy filesystem report: one npm Result with `vulns` ((cve, package, version) triples) and `packages`, plus a
    pip Result with a GPL-3.0 licence finding when `licence`."""
    results = []
    if vulns or packages:
        npm = {'Target': 'package-lock.json', 'Class': 'lang-pkgs', 'Type': 'npm'}
        if packages:
            npm['Packages'] = [{'Name': name, 'Version': version} for name, version in packages]
        if vulns:
            npm['Vulnerabilities'] = [{'VulnerabilityID': cve, 'PkgName': pkg, 'InstalledVersion': version,
                                       'Severity': 'HIGH', 'Title': f'{pkg} issue', 'Description': 'test finding'}
                                      for cve, pkg, version in vulns]
        results.append(npm)
    if licence:
        results.append({'Target': 'requirements.txt', 'Class': 'lang-pkgs', 'Type': 'pip',
                        'Licenses': [{'Name': 'GPL-3.0', 'Confidence': 0.9, 'Severity': 'HIGH',
                                      'Category': 'restricted', 'PkgName': 'copyleft-lib',
                                      'PkgID': 'copyleft-lib@1.2.3', 'FilePath': 'requirements.txt'}],
                        'Packages': [{'ID': 'copyleft-lib@1.2.3', 'Name': 'copyleft-lib', 'Version': '1.2.3'}]})
    return json.dumps({'SchemaVersion': 2, 'ArtifactName': 'src', 'ArtifactType': 'filesystem',
                       'Results': results}).encode()


def gitleaks(*files):
    return json.dumps([{'RuleID': 'generic-api-key', 'Description': 'Generic API Key', 'File': path,
                        'StartLine': 3, 'Secret': 'fixture-value', 'Match': 'key = fixture-value'}
                       for path in files]).encode()


def semgrep(*paths):
    """What the runner delivers for Semgrep: a SARIF log (`semgrep --sarif`, the `Semgrep SARIF` import type), one result
    per path, with the run's `executionSuccessful` set as Semgrep writes it when it found something (exit code 1)."""
    return json.dumps({
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json', 'version': '2.1.0',
        'runs': [{'tool': {'driver': {'name': 'Semgrep OSS', 'rules': [{'id': 'python.lang.security.eval'}]}},
                  'invocations': [{'executionSuccessful': True}],
                  'results': [{'ruleId': 'python.lang.security.eval', 'level': 'error',
                               'message': {'text': 'eval of input'},
                               'locations': [{'physicalLocation': {
                                   'artifactLocation': {'uri': path},
                                   'region': {'startLine': 10, 'snippet': {'text': 'eval(x)'}}}}]}
                              for path in paths]}],
    }).encode()


ACTORS = {
    'human': dict(requested_by_id='user-maintainer', requested_by_actor_type='human', requested_by_name='Maintainer',
                  requested_by_email='maintainer@example.com', requested_by_role='user'),
    'api_token': dict(requested_by_id='api:deploy-pipeline', requested_by_actor_type='api_token',
                      requested_by_name='deploy-pipeline', requested_by_role='api_token', requested_by_token_id=7,
                      requested_by_token_prefix='sec_live_abc'),
    'system': dict(requested_by_id='schedule:3', requested_by_actor_type='system', requested_by_name='Schedule 3',
                   requested_by_role='system'),
}


class RunScanStreamBase(ManualScanTestBase):
    """Jobs as dispatch leaves them (attempt 1, running, a callback credential), delivered through `ingest_report`."""

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Semgrep,Gitleaks')
        self.settings = ms.get_settings()
        self.notify = self._patch('services.notification_service.NotificationService.schedule_scan_notification')
        self._patch('services.ai_review_service.trigger_batch_ai_review')

    def _patch(self, target):
        patcher = patch(target)
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def job(self, scanner='Trivy', *, scope=(), task_scope=None, commit=TRIVY_SHA, actor='human', environment=None):
        environment = environment or self.environment
        job = ManualScanJob(environment_id=environment.id, project_id=self.project.id, status=ms.RUNNING, attempt=1,
                            ref='main', commit_sha=commit, scope_paths=list(scope),
                            config_snapshot={'service': 'manual-scan'}, **ACTORS[actor])
        db.session.add(job)
        db.session.flush()
        task = ManualScanTask(job_id=job.id, scanner=scanner, attempt=1, status=ManualScanTask.STATUS_RUNNING,
                              scope_paths=list(scope if task_scope is None else task_scope),
                              expected_report_kinds=list(ms.REPORT_KINDS_BY_SCANNER[scanner]))
        db.session.add(task)
        db.session.commit()
        _, raw = ms.issue_callback_credential(db.session, job, settings=self.settings, commit=True)
        return job, task, raw

    def deliver(self, job, task, raw, payload, *, exit_code=0, **fields):
        kind = ms.REPORT_KINDS_BY_SCANNER[task.scanner][0]
        return callback.ingest_report(db.session, job_id=job.id, task_id=task.id, raw_token=raw, attempt=1,
                                      report_kind=kind, filename=f'{kind}.json', payload=payload,
                                      reported_checksum=hashlib.sha256(payload).hexdigest(), exit_code=exit_code,
                                      settings=self.settings, **fields)

    def run_scan(self, payload, scanner='Trivy', *, exit_code=0, fields=None, **job_options):
        job, task, raw = self.job(scanner, **job_options)
        return self.deliver(job, task, raw, payload, exit_code=exit_code, **(fields or {}))

    def finding(self, component=None, *, file_path=None, environment=None):
        query = (db.session.query(NativeFinding).join(NativeTest, NativeTest.id == NativeFinding.test_id)
                 .filter(NativeTest.environment_id == (environment or self.environment).id))
        if component is not None:
            query = query.filter(NativeFinding.component_name == component)
        if file_path is not None:
            query = query.filter(NativeFinding.file_path == file_path)
        rows = query.all()
        self.assertEqual(len(rows), 1, [(f.id, f.title, f.component_name, f.file_path) for f in rows])
        db.session.refresh(rows[0])
        return rows[0]

    def imported(self, body):
        self.assertIsNotNone(body['import_id'], body)
        return db.session.get(NativeTestImport, body['import_id'])


class CloseRuleTest(RunScanStreamBase):

    def test_a_whole_repository_run_closes_an_earlier_commits_finding_like_a_reimport(self):
        """(a) The env 240 case: run 20 opened follow-redirects 1.16.0 on one commit; a later run on another commit
        reports only lodash, so follow-redirects is closed, with the lifecycle a plain re-import writes."""
        first = self.imported(self.run_scan(trivy(FOLLOW, LODASH), commit=TRIVY_SHA))
        follow_id = self.finding('follow-redirects').id
        body = self.run_scan(trivy(LODASH, packages=[('follow-redirects', '1.16.2'), ('lodash', '1.0.0')]),
                             commit=OTHER_SHA)
        second = self.imported(body)

        self.assertNotEqual(first.test_id, second.test_id)               # a new n_test per run, one stream
        tests = {db.session.get(NativeTest, i.test_id) for i in (first, second)}
        self.assertEqual({(t.title, t.service) for t in tests}, {('Manual Scan (Trivy)', 'manual-scan')})
        self.assertEqual({t.commit_hash for t in tests}, {TRIVY_SHA, OTHER_SHA})

        follow = self.finding('follow-redirects')
        self.assertEqual(follow.id, follow_id)
        self.assertFalse(follow.active)
        self.assertIsNotNone(follow.mitigated)
        self.assertTrue(self.finding('lodash').active)
        self.assertEqual(db.session.query(NativeFinding).count(), 2)      # matched, not copied

        self.assertEqual((second.findings_new, second.findings_closed), (0, 1))
        self.assertIsNone(second.close_skip_reason)
        self.assertEqual(second.import_channel, 'manual_scan_callback')
        observation = (db.session.query(NativeFindingObservation)
                       .filter_by(test_import_id=second.id, finding_id=follow_id).one())
        self.assertEqual((observation.outcome, observation.run_authority), ('closed', 'authoritative'))
        self.assertEqual((observation.test_title, observation.service), ('Manual Scan (Trivy)', 'manual-scan'))

        receipt = db.session.get(ManualScanReport, body['receipt_id'])
        self.assertEqual(receipt.findings_closed, 1)                     # the job page's "closed" tally
        self.assertEqual(body['findings']['closed'], 1)
        self.assertTrue(any(call.args[-1] == second.id for call in self.notify.call_args_list))

    def test_the_close_is_what_a_plain_reimport_of_the_same_stream_does(self):
        """(a) Parity: the same two reports re-imported straight through `ImportService` into the same identity in
        another Environment close the same finding with the same outcome."""
        from services.import_service import ImportService
        self.run_scan(trivy(FOLLOW, LODASH))
        run = self.imported(self.run_scan(trivy(LODASH)))

        twin = NativeEnvironment(name='Twin', product_id=self.project.id)
        db.session.add(twin)
        db.session.commit()
        plain = None
        for build, report in ((1001, trivy(FOLLOW, LODASH)), (2001, trivy(LODASH))):
            plain = ImportService(db.session).reimport_scan(
                product_name=self.project.name, project_name=twin.name, environment_name=twin.name,
                scan_type=ms.import_scan_type('Trivy'), file_obj=io.BytesIO(report),
                filename='trivy.json', branch_tag='main', commit_hash=TRIVY_SHA, build_id=str(build),
                service='manual-scan', test_title='Manual Scan (Trivy)', close_old_findings=True, scan_scope='vuln')
        self.assertEqual((plain.findings_new, plain.findings_closed, plain.close_skip_reason),
                         (run.findings_new, run.findings_closed, run.close_skip_reason))
        outcomes = lambda imp: sorted(o.outcome for o in db.session.query(NativeFindingObservation)  # noqa: E731
                                      .filter_by(test_import_id=imp.id))
        self.assertEqual(outcomes(plain), outcomes(run))

    def test_a_scoped_run_closes_nothing(self):
        """(b) A job scope or a task scope alone: re-imported (matched), never closed."""
        self.run_scan(trivy(FOLLOW, LODASH))
        for options in ({'scope': ['services/api']}, {'task_scope': ['web']}):
            with self.subTest(**options):
                imported = self.imported(self.run_scan(trivy(LODASH), **options))
                self.assertTrue(self.finding('follow-redirects').active)
                self.assertEqual(imported.findings_closed, 0)
                self.assertEqual(imported.findings_new, 0)              # lodash matched, not a copy
                self.assertEqual(imported.close_skip_reason, 'not_requested: close_old_findings=false')

    def test_a_failed_or_incomplete_run_closes_nothing(self):
        """(c) Trivy exit code 1 (an error, not findings), and a Trivy run with unresolved Maven versions."""
        self.run_scan(trivy(FOLLOW, LODASH))
        failed = self.run_scan(trivy(LODASH), exit_code=1)
        self.assertEqual(failed['task_status'], ManualScanTask.STATUS_FAILED)
        self.assertEqual(self.imported(failed).close_skip_reason, 'not_requested: close_old_findings=false')
        self.assertTrue(self.finding('follow-redirects').active)

        incomplete = self.run_scan(trivy(LODASH), fields={'maven_versions_unresolved': '3'})
        self.assertEqual(incomplete['task_status'], ManualScanTask.STATUS_SUCCEEDED)
        self.assertEqual(self.imported(incomplete).findings_closed, 0)
        self.assertTrue(self.finding('follow-redirects').active)

    def test_the_close_rule_itself(self):
        """(c) Timed-out and cancelled jobs or tasks, failure exit codes, scopes and incomplete runs; the
        "findings found" code of a scanner is a success."""
        def case(scanner='Trivy', exit_code=0, job_status=ms.IMPORTING, task_status='importing', scope=(),
                 task_scope=(), incomplete=False):
            job = SimpleNamespace(scope_paths=list(scope), status=job_status)
            task = SimpleNamespace(scanner=scanner, scope_paths=list(task_scope), status=task_status)
            return callback.repository_closes_old_findings(job, task, exit_code, incomplete=incomplete)

        self.assertTrue(case())
        self.assertTrue(case(exit_code=None))
        self.assertTrue(case('Semgrep', exit_code=1))                    # Semgrep: 1 = findings found
        self.assertTrue(case('Gitleaks'))
        self.assertFalse(case(exit_code=1))                              # Trivy: any non-zero code is an error
        self.assertFalse(case('Gitleaks', exit_code=1))
        self.assertFalse(case('Semgrep', exit_code=2))
        self.assertFalse(case(job_status=ms.TIMED_OUT))
        self.assertFalse(case(job_status=ms.CANCELLED))
        self.assertFalse(case(task_status=ManualScanTask.STATUS_TIMED_OUT))
        self.assertFalse(case(task_status=ManualScanTask.STATUS_CANCELLED))
        self.assertFalse(case(scope=['api']))
        self.assertFalse(case(task_scope=['api']))
        self.assertFalse(case('Trivy Image', task_scope=['registry.example/app@sha256:' + 'd' * 64]))
        self.assertFalse(case(incomplete=True))

    def test_a_timed_out_job_cannot_deliver_and_closes_nothing(self):
        """(c) A job that timed out is terminal: its late report is refused before any import."""
        self.run_scan(trivy(FOLLOW, LODASH))
        job, task, raw = self.job()
        job.status = ms.TIMED_OUT
        db.session.commit()
        before = db.session.query(NativeTestImport).count()
        with self.assertRaises(ms.CallbackRejected):
            self.deliver(job, task, raw, trivy(LODASH))
        self.assertEqual(db.session.query(NativeTestImport).count(), before)
        self.assertTrue(self.finding('follow-redirects').active)

    def test_a_trivy_vulnerability_run_never_closes_a_licence_finding(self):
        """(d) The run declares Trivy's `--scanners` value. An empty report proves the vulnerability is gone (the
        declaration makes it authoritative for that class) and says nothing about licences."""
        self.run_scan(trivy(LODASH, licence=True))
        licence = self.finding('copyleft-lib')
        self.assertIn('license', [str(tag).lower() for tag in licence.tags or []])

        imported = self.imported(self.run_scan(trivy()))
        self.assertFalse(self.finding('lodash').active)
        self.assertTrue(self.finding('copyleft-lib').active)
        self.assertEqual(imported.findings_closed, 1)
        self.assertIn('scope:declared:vulnerability', imported.import_options)

    def test_a_late_report_of_an_older_job_does_not_close_what_a_newer_run_left_open(self):
        """(e) Job 1 is enqueued before job 2 but delivers after it. Job 2 still saw follow-redirects; job 1 did not.
        The build id orders the runs, so job 1 is superseded and closes nothing."""
        self.run_scan(trivy(FOLLOW, LODASH))
        older = self.job(commit=TRIVY_SHA)
        newer = self.job(commit=OTHER_SHA)
        self.assertLess(int(callback.manual_scan_build_id(older[0], older[1], 1)),
                        int(callback.manual_scan_build_id(newer[0], newer[1], 1)))
        self.deliver(*newer, trivy(FOLLOW, LODASH))
        late = self.imported(self.deliver(*older, trivy(LODASH)))

        self.assertTrue(self.finding('follow-redirects').active)
        self.assertEqual(late.findings_closed, 0)
        self.assertTrue(late.close_skip_reason.startswith('run_superseded'), late.close_skip_reason)

    def test_the_trigger_makes_no_difference(self):
        """(f) The Run scan form (a person), `POST /api/v3/scans/` (an API token) and a schedule (the system): the
        same two runs give the same import in each Environment."""
        outcomes = {}
        for actor in ACTORS:
            environment = NativeEnvironment(name=f'Env {actor}', product_id=self.project.id,
                                            source_code_management_uri=self.environment.source_code_management_uri)
            db.session.add(environment)
            db.session.commit()
            self.run_scan(trivy(FOLLOW, LODASH), actor=actor, environment=environment)
            imported = self.imported(self.run_scan(trivy(LODASH), actor=actor, environment=environment))
            self.assertFalse(self.finding('follow-redirects', environment=environment).active)
            outcomes[actor] = (imported.findings_new, imported.findings_closed, imported.findings_reactivated,
                               imported.close_skip_reason, imported.import_options)
            self.assertEqual(imported.initiator_type, actor)
        self.assertEqual(len(set(outcomes.values())), 1, outcomes)

    def test_a_closed_finding_seen_again_is_reopened(self):
        """(g) `do_not_reactivate=False`: the same finding row, active again, counted on the receipt."""
        self.run_scan(trivy(LODASH))
        lodash_id = self.finding('lodash').id
        self.assertEqual(self.imported(self.run_scan(trivy())).findings_closed, 1)
        self.assertFalse(self.finding('lodash').active)

        body = self.run_scan(trivy(LODASH))
        lodash = self.finding('lodash')
        self.assertEqual(lodash.id, lodash_id)
        self.assertTrue(lodash.active)
        self.assertEqual(self.imported(body).findings_reactivated, 1)
        self.assertEqual(db.session.get(ManualScanReport, body['receipt_id']).findings_reactivated, 1)

    def test_gitleaks_and_semgrep_close_like_trivy(self):
        """(i) K1: a Gitleaks secret no longer in the working tree is closed. Semgrep too, delivered with its
        "findings found" exit code 1."""
        self.run_scan(gitleaks('config/a.py', 'config/b.py'), 'Gitleaks')
        imported = self.imported(self.run_scan(gitleaks('config/a.py'), 'Gitleaks'))
        self.assertEqual(imported.findings_closed, 1)
        self.assertFalse(self.finding(file_path='config/b.py').active)
        self.assertTrue(self.finding(file_path='config/a.py').active)

        self.run_scan(semgrep('src/app.py', 'src/b.py'), 'Semgrep', exit_code=1)
        imported = self.imported(self.run_scan(semgrep('src/app.py'), 'Semgrep', exit_code=1))
        self.assertEqual(imported.findings_closed, 1)
        self.assertFalse(self.finding(file_path='src/b.py').active)

    def test_a_clean_gitleaks_run_with_exit_code_zero_succeeds_and_closes(self):
        """GITLEAKS-CLEAN-01: the runner delivered exit code 0 and the report is `[]` (what the rehearsal install's clean
        repository did): the task succeeds, and as the report is complete the run closes the stream's earlier secret."""
        self.run_scan(gitleaks('config/a.py'), 'Gitleaks')
        body = self.run_scan(b'[]', 'Gitleaks', exit_code=0)
        self.assertEqual(body['task_status'], ManualScanTask.STATUS_SUCCEEDED)
        imported = self.imported(body)
        self.assertEqual(imported.status, 'ok')
        self.assertEqual(imported.findings_closed, 1)
        self.assertFalse(self.finding(file_path='config/a.py').active)
        self.assertEqual(db.session.get(ManualScanReport, body['receipt_id']).scan_status, 'ok')

    def test_a_clean_gitleaks_run_on_a_stream_with_nothing_open_succeeds(self):
        body = self.run_scan(b'[]', 'Gitleaks', exit_code=0)
        self.assertEqual(body['task_status'], ManualScanTask.STATUS_SUCCEEDED)
        self.assertEqual(self.imported(body).findings_new, 0)

    def test_a_gitleaks_empty_report_without_an_exit_code_keeps_the_unknown_outcome(self):
        """A sender that delivers no exit code (an older one, a hand-made call) has proved nothing: `[]` is unknown,
        the task is rejected as before, and the earlier secret stays open."""
        self.run_scan(gitleaks('config/a.py'), 'Gitleaks')
        body = self.run_scan(b'[]', 'Gitleaks', exit_code=None)
        self.assertEqual(body['task_status'], ManualScanTask.STATUS_FAILED)
        imported = self.imported(body)
        self.assertEqual(imported.status, 'unknown')
        self.assertEqual(imported.findings_closed, 0)
        self.assertTrue(self.finding(file_path='config/a.py').active)
        receipt = db.session.get(ManualScanReport, body['receipt_id'])
        self.assertEqual(receipt.status, ManualScanReport.STATUS_REJECTED)
        self.assertEqual(receipt.scan_status, 'unverified')

    def test_a_gitleaks_empty_report_of_a_failed_run_fails_and_closes_nothing(self):
        """Exit code 1 (an error), 78 (never started) and 137 (killed) prove nothing, whatever the report holds."""
        self.run_scan(gitleaks('config/a.py'), 'Gitleaks')
        for code in (1, 78, 137):
            body = self.run_scan(b'[]', 'Gitleaks', exit_code=code, commit=OTHER_SHA)
            self.assertEqual(body['task_status'], ManualScanTask.STATUS_FAILED, code)
            self.assertEqual(self.imported(body).findings_closed, 0, code)
        self.assertTrue(self.finding(file_path='config/a.py').active)

    def test_a_scoped_clean_gitleaks_run_succeeds_but_closes_nothing(self):
        """The proof makes the report complete, not the run whole: a one-directory scope never closes (b)."""
        self.run_scan(gitleaks('config/a.py'), 'Gitleaks')
        body = self.run_scan(b'[]', 'Gitleaks', exit_code=0, scope=['api'], commit=OTHER_SHA)
        self.assertEqual(body['task_status'], ManualScanTask.STATUS_SUCCEEDED)
        self.assertEqual(self.imported(body).findings_closed, 0)
        self.assertTrue(self.finding(file_path='config/a.py').active)

    def test_only_gitleaks_reads_the_exit_code_as_proof(self):
        """Trivy and Semgrep prove completeness in their reports; the exit code is no proof for them, nor for a blank,
        a word or a bool."""
        proves = callback.exit_code_proves_run_finished
        self.assertTrue(proves('Gitleaks', 0))
        self.assertTrue(proves('Gitleaks', '0'))
        for code in (None, '', 'zero', 1, 78, 137, True, False):
            self.assertFalse(proves('Gitleaks', code), code)
        for scanner in ('Trivy', 'Semgrep', 'Trivy Image', 'OSV-Scanner', 'Syft', 'Dependency-Check', 'Grype'):
            self.assertFalse(proves(scanner, 0), scanner)

    def test_a_bare_empty_gitleaks_array_uploaded_from_ci_stays_unknown(self):
        """The import service with no declaration (CI upload, v2/v3): `[]` is valid, unknown and closes nothing."""
        from services.parsers.secrets import GitleaksParser
        result = GitleaksParser().parse_report(io.BytesIO(b'[]'), 'gitleaks.json')
        self.assertTrue(result.format_valid)
        self.assertIsNone(result.scan_complete)
        self.assertFalse(result.may_close_old)
        self.assertEqual(result.status, 'unknown')

    def test_the_component_inventory_follows_the_closing_run(self):
        """(6) MAL-01: a run that closes replaces the stream's earlier component lists with its own."""
        first = self.imported(self.run_scan(trivy(LODASH, packages=[('lodash', '1.0.0'), ('left-pad', '1.3.0')])))
        second = self.imported(self.run_scan(trivy(LODASH, packages=[('lodash', '1.0.0')])))
        self.assertEqual(db.session.query(NativeScanComponent).filter_by(test_id=first.test_id).count(), 0)
        self.assertGreater(db.session.query(NativeScanComponent).filter_by(test_id=second.test_id).count(), 0)


class IdempotencyTest(RunScanStreamBase):

    def test_a_retried_delivery_imports_and_closes_once(self):
        """(h) The runner resends the same bytes after a lost response: the receipt answers with the same import."""
        self.run_scan(trivy(FOLLOW, LODASH))
        job, task, raw = self.job()
        first = self.deliver(job, task, raw, trivy(LODASH))
        imports = db.session.query(NativeTestImport).count()
        again = self.deliver(job, task, raw, trivy(LODASH))

        self.assertTrue(again['duplicate'])
        self.assertEqual(again['import_id'], first['import_id'])
        self.assertEqual(again['findings']['closed'], 1)
        self.assertEqual(db.session.query(NativeTestImport).count(), imports)
        follow_id = self.finding('follow-redirects').id
        self.assertEqual(db.session.query(NativeFindingObservation)
                         .filter_by(finding_id=follow_id, outcome='closed').count(), 1)

    def test_an_import_committed_without_its_receipt_is_found_again_not_redone(self):
        """(h) A worker died between the import's commit and the receipt: the same delivery re-imported is the
        import's idempotent replay (same build id, commit, bytes and options), and `recover_missing_receipt` finds
        it by the build id the re-import wrote."""
        self.run_scan(trivy(FOLLOW, LODASH))
        job, task, raw = self.job()
        body = self.deliver(job, task, raw, trivy(LODASH))
        imports = db.session.query(NativeTestImport).count()

        replay = callback._import_payload(db.session, job, task, trivy(LODASH), 'trivy_report.json', 1, exit_code=0)
        self.assertEqual(replay.id, body['import_id'])
        self.assertTrue(getattr(replay, '_idempotent_replay', False))
        self.assertEqual(db.session.query(NativeTestImport).count(), imports)

        test = db.session.get(NativeTest, replay.test_id)
        self.assertEqual(test.build_id, str(job.id * 1000 + 1))
        db.session.delete(db.session.get(ManualScanReport, body['receipt_id']))
        db.session.commit()
        self.assertTrue(callback.recover_missing_receipt(db.session, job, task))
        db.session.commit()
        receipt = db.session.query(ManualScanReport).filter_by(task_id=task.id).one()
        self.assertEqual((receipt.result_test_import_id, receipt.findings_closed), (body['import_id'], 1))
        self.assertEqual(db.session.query(NativeFindingObservation).filter_by(outcome='closed').count(), 1)


class TrivyScopeDeclarationTest(unittest.TestCase):
    """No database: the declared scope and the argument list read one constant."""

    def test_both_trivy_argument_lists_run_the_declared_scanners(self):
        fs = k8s._trivy_argv('/workspace/.reports/trivy.json', [])
        image = k8s._trivy_image_argv('/workspace/.reports/trivy-image.json',
                                      ['registry.example/team/api@sha256:' + 'd' * 64])
        for argv in (fs, image):
            self.assertEqual(argv[argv.index('--scanners') + 1], k8s.TRIVY_SCANNERS)
        self.assertEqual(k8s.declared_scan_scope('Trivy'), k8s.TRIVY_SCANNERS)
        self.assertEqual(k8s.declared_scan_scope('Trivy Image'), k8s.TRIVY_SCANNERS)
        for scanner in ('Semgrep', 'Gitleaks', 'OSV-Scanner', 'Dependency-Check', 'Syft'):
            self.assertIsNone(k8s.declared_scan_scope(scanner))

    def test_the_build_id_orders_jobs_and_is_stable_per_attempt(self):
        job, task = SimpleNamespace(id=41, kind='repository'), SimpleNamespace(id=7)
        self.assertEqual(callback.manual_scan_build_id(job, task, 1), '41001')
        self.assertEqual(callback.manual_scan_build_id(job, task, 1), callback.manual_scan_build_id(job, task, 1))
        self.assertLess(int(callback.manual_scan_build_id(job, task, 2)),
                        int(callback.manual_scan_build_id(SimpleNamespace(id=42), task, 1)))


if __name__ == '__main__':
    unittest.main()
