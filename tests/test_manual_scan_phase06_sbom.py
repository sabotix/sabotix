import hashlib
import json

from models import db
from models.manual_scan import ManualScanJob, ManualScanTask, ManualScanReport
import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
import services.manual_scan_callback_service as callback_service
from tests.manual_scan_test_utils import ManualScanTestBase


CYCLONEDX_FIXTURE = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.4",
    "version": 1,
    "components": [
        {
            "type": "library",
            "name": "flask",
            "version": "3.0.0",
            "purl": "pkg:pypi/flask@3.0.0"
        },
        {
            "type": "library",
            "name": "werkzeug",
            "version": "3.0.1",
            "purl": "pkg:pypi/werkzeug@3.0.1"
        }
    ]
}


class TestPhase06SyftSbom(ManualScanTestBase):
    def test_syft_argv_and_support(self):
        assert k8s.scanner_is_supported('Syft') is True

        # Default root
        argv_root = k8s.scanner_argv('Syft', report_path='/workspace/.reports/sbom.json', scope_paths=[])
        assert f'dir:{k8s.SOURCE_PATH}' in argv_root
        assert '-o' in argv_root
        assert 'cyclonedx-json=/workspace/.reports/sbom.json' in argv_root

        # Scoped subfolder
        argv_scoped = k8s.scanner_argv('Syft', report_path='/workspace/.reports/sbom.json', scope_paths=['client'])
        assert f'dir:{k8s.SOURCE_PATH}/client' in argv_scoped

    def test_syft_scanner_container_generation(self):
        class DummyTask:
            id = 10
            scanner = 'Syft'
            scope_paths = []
            expected_report_kinds = ['sbom']

        class DummyJob:
            attempt = 1

        container = k8s.scanner_container(DummyTask(), DummyJob(), image='syft:latest')
        assert container['name'] == 'scanner-syft'
        assert '--scanner' in container['args']
        assert 'Syft' in container['args']
        assert '--report-kind' in container['args']
        assert 'sbom' in container['args']

    def test_report_artifact_data_storage(self):
        job = ManualScanJob(
            environment_id=self.environment.id,
            project_id=self.project.id,
            commit_sha="a" * 40,
            ref="main",
            status=ms.RUNNING,
            attempt=1,
            requested_by_id=self.maintainer.id,
        )
        db.session.add(job)
        db.session.flush()

        task = ManualScanTask(
            job_id=job.id,
            scanner="Syft",
            expected_report_kinds=["sbom"],
            status=ms.RUNNING,
            attempt=1,
        )
        db.session.add(task)
        db.session.flush()

        _, raw_token = ms.issue_callback_credential(db.session, job)
        db.session.commit()

        sbom_bytes = json.dumps(CYCLONEDX_FIXTURE).encode('utf-8')
        checksum = hashlib.sha256(sbom_bytes).hexdigest()

        resp = callback_service.ingest_report(
            db.session,
            job_id=job.id,
            task_id=task.id,
            raw_token=raw_token,
            attempt=1,
            report_kind='sbom',
            filename='cyclonedx-sbom.json',
            payload=sbom_bytes,
            reported_checksum=checksum,
            exit_code=0,
        )
        assert resp['receipt_id'] is not None

        receipt = db.session.get(ManualScanReport, resp['receipt_id'])
        assert receipt is not None
        assert receipt.artifact_data is not None
        assert 'CycloneDX' in receipt.artifact_data
        assert receipt.size_bytes == len(sbom_bytes)
        assert receipt.checksum_sha256 == checksum

    def _seed_report(self):
        job = ManualScanJob(
            environment_id=self.environment.id,
            project_id=self.project.id,
            commit_sha="b" * 40,
            ref="main",
            status=ms.SUCCEEDED,
            attempt=1,
            requested_by_id=self.maintainer.id,
        )
        db.session.add(job)
        db.session.flush()

        task = ManualScanTask(
            job_id=job.id,
            scanner="Syft",
            expected_report_kinds=["sbom"],
            status=ms.SUCCEEDED,
            attempt=1,
        )
        db.session.add(task)
        db.session.flush()

        report = ManualScanReport(
            job_id=job.id,
            task_id=task.id,
            attempt=1,
            report_kind='sbom',
            filename='test-sbom.json',
            checksum_sha256='c' * 64,
            size_bytes=100,
            artifact_data='{"bomFormat": "CycloneDX"}',
            status=ManualScanReport.STATUS_IMPORTED,
        )
        db.session.add(report)
        db.session.commit()
        return report

    def test_download_report_endpoint_unauthenticated(self):
        report = self._seed_report()
        res = self.client.get(f'/manual-scans/reports/{report.id}/download')
        assert res.status_code in (302, 401)

    def test_download_report_endpoint_maintainer(self):
        report = self._seed_report()
        self.login(self.maintainer.id)
        res = self.client.get(f'/manual-scans/reports/{report.id}/download')
        assert res.status_code == 200
        assert res.mimetype == 'application/json'
        assert b'CycloneDX' in res.data
        assert 'attachment; filename="test-sbom.json"' in res.headers.get('Content-Disposition', '')

    def test_download_report_endpoint_unauthorized(self):
        report = self._seed_report()
        other = self.make_user('unauth-user')
        self.login(other.id)
        res = self.client.get(f'/manual-scans/reports/{report.id}/download')
        assert res.status_code == 403

    def test_syft_multi_scope_rejected(self):
        """MSR-06A: Syft must explicitly refuse multi-scope instead of silently dropping secondary paths."""
        import pytest
        with pytest.raises(ms.ManualScanConflict, match="at most one directory scope"):
            k8s.scanner_argv('Syft', report_path='/workspace/.reports/sbom.json', scope_paths=['client', 'server'])
