"""RUNSCAN-03: the SEC-09-F1 close-candidates list is retired end to end.

Repository run scans close unreported findings on a successful whole-repository run like any scan stream (RUNSCAN-01),
so the manual close-candidates service, POST routes, job-detail card, JS wiring and JS catalogue keys are gone.
"""
import importlib
from datetime import datetime, timedelta
from pathlib import Path

from models import db
from models.manual_scan import ManualScanJob, ManualScanReport, ManualScanTask
from services import manual_scan_service as ms
from services.locale_service import js_messages
from tests.manual_scan_test_utils import ManualScanTestBase

ROOT = Path(__file__).resolve().parent.parent
SHA = 'c' * 40
T0 = datetime(2026, 12, 10, 10, 0, 0)


class NoCloseCandidatesTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Semgrep')

    def _make_succeeded_semgrep_job(self):
        job = ManualScanJob(
            environment_id=self.environment.id,
            project_id=self.project.id,
            status=ms.SUCCEEDED,
            requested_by_id=self.maintainer.id,
            ref='main',
            commit_sha=SHA,
            attempt=1,
            queued_at=T0 - timedelta(minutes=2),
            started_at=T0 - timedelta(minutes=1),
            finished_at=T0,
            config_snapshot={'scanners': ['Semgrep'], 'semgrep_rulesets': ['/opt/scan-runner/rules/bundled']},
            k8s_namespace='example-dev',
            k8s_job_name='mscan-runscan03-1',
        )
        db.session.add(job)
        db.session.flush()
        task = ManualScanTask(
            job_id=job.id,
            scanner='Semgrep',
            status=ManualScanTask.STATUS_SUCCEEDED,
            attempt=1,
            started_at=T0 - timedelta(minutes=1),
            finished_at=T0,
        )
        db.session.add(task)
        db.session.flush()
        db.session.add(ManualScanReport(
            job_id=job.id,
            task_id=task.id,
            attempt=1,
            report_kind='sarif',
            status=ManualScanReport.STATUS_IMPORTED,
            checksum_sha256='0' * 64,
            size_bytes=128,
            scan_status='ok',
        ))
        db.session.commit()
        return job

    def test_job_detail_renders_without_close_candidates_section(self):
        job = self._make_succeeded_semgrep_job()
        self.login(self.maintainer.id)
        for path in (f'/scans/{job.id}', f'/manual-scans/{job.id}'):
            with self.subTest(path=path):
                resp = self.client.get(path)
                self.assertEqual(resp.status_code, 200)
                html = resp.get_data(as_text=True)
                for gone in ('data-close-candidates', 'data-live-section="candidates"',
                             'data-close-candidates-form', 'data-close-box', 'close-candidates',
                             'Findings this scan did not report'):
                    self.assertNotIn(gone, html, gone)

    def test_close_candidates_post_routes_are_gone(self):
        job = self._make_succeeded_semgrep_job()
        endpoints = {rule.endpoint for rule in self.app.url_map.iter_rules()}
        self.assertNotIn('manual_scans.close_candidates_post', endpoints)
        self.login(self.maintainer.id)
        for path in (f'/scans/{job.id}/close-candidates', f'/manual-scans/{job.id}/close-candidates'):
            with self.subTest(path=path):
                resp = self.client.post(path, data={'finding_ids': '[]'})
                self.assertIn(resp.status_code, (404, 405))

    def test_service_js_and_js_catalogue_keys_are_gone(self):
        with self.assertRaises(ModuleNotFoundError):
            importlib.import_module('services.manual_scan_close_candidates')
        for rel in ('static/js/secops.js', 'static/js/scan_detail.js'):
            source = (ROOT / rel).read_text(encoding='utf-8')
            self.assertNotIn('initCloseCandidates', source, rel)
            self.assertNotIn('close_candidates', source, rel)
        with self.app.test_request_context('/'):
            keys = [key for key in js_messages() if key.startswith('close_candidates.')]
        self.assertEqual(keys, [])


if __name__ == '__main__':
    import unittest
    unittest.main()
