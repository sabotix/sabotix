"""SYFT-INV-01: an SBOM from an inventory scanner is a succeeded task; the same import from a vulnerability scanner fails.

A CycloneDX BOM with no `vulnerabilities` array is imported as `unknown` with the parser's `inventory_only` mark: its
components are stored and it closes nothing. The callback used to treat every import that was not `ok` as a rejected
receipt and a failed task, so a Syft task (report kind `sbom`, import type `CycloneDX SBOM`) showed a failure although
its inventory was stored. `manual_scan_service.INVENTORY_SCANNERS` names the scanners whose job is inventory:

| scanner                   | import                          | receipt status / scan_status | task      |
|---------------------------|---------------------------------|------------------------------|-----------|
| Syft                      | `unknown` + `inventory_only`    | `imported` / `inventory`     | succeeded |
| Syft                      | `unknown` (no marker)           | `rejected` / `unverified`    | failed    |
| Trivy (any other scanner) | `unknown` + `inventory_only`    | `rejected` / `inventory`     | failed    |
"""
import hashlib
import json
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ManualScanReport, ManualScanTask
from models.native import NativeTestImport
from services import manual_scan_callback_service as callback
from services import manual_scan_service as ms
from services import scan_live_service as live
from services import scan_runner_service as runner
from tests.manual_scan_test_utils import TRIVY_REPORT, FakeK8sTransport, ManualScanTestBase

INVENTORY = {'inventory_only': True}
#: What Syft writes with `-o cyclonedx-json`: components, and no `vulnerabilities` key.
SYFT_SBOM = json.dumps({
    'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
    'metadata': {'tools': {'components': [{'type': 'application', 'name': 'syft', 'version': '1.0.0'}]}},
    'components': [{'type': 'library', 'name': 'requests', 'version': '2.31.0',
                    'purl': 'pkg:pypi/requests@2.31.0', 'bom-ref': 'pkg:pypi/requests@2.31.0'}],
}).encode()


class InventoryScannerConstantTest(unittest.TestCase):

    def test_syft_is_the_inventory_scanner_and_the_vulnerability_scanners_are_not(self):
        self.assertTrue(ms.is_inventory_scanner('Syft'))
        for scanner in ('Trivy', 'Trivy Image', 'OSV-Scanner', 'Dependency-Check', 'Semgrep', 'Gitleaks'):
            self.assertFalse(ms.is_inventory_scanner(scanner), scanner)

    def test_every_inventory_scanner_is_a_scanner_the_runner_knows(self):
        for scanner in ms.INVENTORY_SCANNERS:
            self.assertIn(scanner, ms.REPORT_KINDS_BY_SCANNER)
            self.assertEqual(ms.import_scan_type(scanner), 'CycloneDX SBOM')


class InventoryTaskFlowTest(ManualScanTestBase):
    """The callback end to end, minus the cluster (the harness of `test_manual_scan_receipt_status`)."""

    def _start(self, scanner):
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Syft')
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        self.job = self.enqueue(scope_paths='services/api', scanners=[scanner])
        result = runner.dispatch_job(db.session, self.job, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        self.task = self.job.tasks[0]
        self.assertEqual(self.task.scanner, scanner)

    def _post(self, payload, **fields):
        token = self.transport.secret_data(f'mscan-callback-{self.job.id}-{self.job.attempt}')['token']
        fields.setdefault('attempt', self.task.attempt)
        fields.setdefault('report_kind', self.task.expected_report_kinds[0])
        fields.setdefault('checksum_sha256', hashlib.sha256(payload).hexdigest())
        return self.client.post(self.report_url(self.job.id, self.task.id), data=self.multipart(payload, **fields),
                                headers={'Authorization': f'Bearer {token}'}, content_type='multipart/form-data')

    def _delivered(self, response):
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        body = response.get_json()
        return body, db.session.get(ManualScanReport, body['receipt_id'])

    @staticmethod
    def _fake_import(status, meta):
        return SimpleNamespace(id=None, status=status, scan_metadata=meta, diagnostics='the parser says so',
                               findings_new=0, findings_closed=0, findings_reactivated=0)

    def test_a_syft_sbom_reaches_the_callback_as_an_inventory_only_import(self):
        """The trace: the Syft task's report kind is `sbom`, the parser is `CycloneDX SBOM`, the import is
        `unknown` + `inventory_only` (nothing is patched here)."""
        self._start('Syft')
        self.assertEqual(self.task.expected_report_kinds, ['sbom'])
        body, _receipt = self._delivered(self._post(SYFT_SBOM, exit_code=0))
        import_row = db.session.get(NativeTestImport, body['import_id'])
        self.assertEqual(import_row.status, 'unknown')
        self.assertTrue((import_row.scan_metadata or {}).get('inventory_only'))

    def test_a_syft_inventory_is_a_succeeded_task_with_an_accepted_receipt(self):
        self._start('Syft')
        body, receipt = self._delivered(self._post(SYFT_SBOM, exit_code=0))
        self.assertEqual((body['scan_status'], receipt.scan_status), ('inventory', 'inventory'))
        self.assertEqual(receipt.status, ManualScanReport.STATUS_IMPORTED)
        self.assertIsNone(receipt.error)
        self.assertIsNone(receipt.error_i18n)
        self.assertEqual(self.task.status, ManualScanTask.STATUS_SUCCEEDED)
        self.assertIsNone(self.task.error)
        self.assertEqual(body['task_status'], ManualScanTask.STATUS_SUCCEEDED)
        self.assertEqual(self.job.status, ms.SUCCEEDED)

    def test_a_syft_failure_exit_code_still_fails_the_task(self):
        self._start('Syft')
        with patch.object(callback, '_import_payload', return_value=self._fake_import('unknown', INVENTORY)), \
                patch.object(callback, '_exit_code_is_failure', return_value=True):
            _body, receipt = self._delivered(self._post(SYFT_SBOM, exit_code=1))
        self.assertEqual(receipt.scan_status, 'inventory')
        self.assertEqual(self.task.status, ManualScanTask.STATUS_FAILED)

    def test_a_syft_import_the_parser_could_not_vouch_for_is_still_a_failure(self):
        self._start('Syft')
        with patch.object(callback, '_import_payload', return_value=self._fake_import('unknown', None)):
            _body, receipt = self._delivered(self._post(SYFT_SBOM, exit_code=0))
        self.assertEqual(receipt.scan_status, 'unverified')
        self.assertEqual(receipt.status, ManualScanReport.STATUS_REJECTED)
        self.assertEqual(receipt.error, 'the parser says so')
        self.assertEqual(self.task.status, ManualScanTask.STATUS_FAILED)

    def test_a_vulnerability_scanner_that_delivered_only_an_inventory_fails_with_a_reason(self):
        self._start('Trivy')
        with patch.object(callback, '_import_payload', return_value=self._fake_import('unknown', INVENTORY)):
            body, receipt = self._delivered(self._post(SYFT_SBOM, exit_code=0))
        self.assertEqual((body['scan_status'], receipt.scan_status), ('inventory', 'inventory'))
        self.assertEqual(receipt.status, ManualScanReport.STATUS_REJECTED)
        self.assertEqual(self.task.status, ManualScanTask.STATUS_FAILED)
        reason = self.task.error_i18n
        reason = reason[0] if isinstance(reason, list) else reason
        self.assertEqual(reason.get('msgid'), callback.INVENTORY_UNEXPECTED_MESSAGE)
        self.assertEqual(reason.get('params'), {'scanner': 'Trivy'})
        self.assertIn('Trivy delivered only a component inventory', self.task.error)

    def test_a_clean_trivy_scan_is_unchanged(self):
        self._start('Trivy')
        body, receipt = self._delivered(self._post(TRIVY_REPORT, exit_code=0))
        self.assertEqual((body['scan_status'], receipt.status), ('ok', ManualScanReport.STATUS_IMPORTED))
        self.assertEqual(self.task.status, ManualScanTask.STATUS_SUCCEEDED)

    def _recover(self, scanner, payload, meta):
        """Deliver `payload`, drop the receipt, give the import `unknown` + `meta`, and recover the receipt."""
        self._start(scanner)
        body, _receipt = self._delivered(self._post(payload, exit_code=0))
        import_row = db.session.get(NativeTestImport, body['import_id'])
        db.session.query(ManualScanReport).filter_by(task_id=self.task.id).delete()
        import_row.status, import_row.scan_metadata = 'unknown', meta
        self.task.status = ManualScanTask.STATUS_RUNNING
        db.session.commit()
        self.assertTrue(callback.recover_missing_receipt(db.session, self.job, self.task))
        return db.session.query(ManualScanReport).filter_by(task_id=self.task.id).one()

    def test_a_recovered_syft_inventory_is_accepted(self):
        recovered = self._recover('Syft', SYFT_SBOM, INVENTORY)
        self.assertEqual((recovered.status, recovered.scan_status), (ManualScanReport.STATUS_IMPORTED, 'inventory'))
        self.assertEqual(self.task.status, ManualScanTask.STATUS_SUCCEEDED)
        self.assertIsNone(recovered.error)

    def test_a_recovered_unvouched_syft_import_fails(self):
        recovered = self._recover('Syft', SYFT_SBOM, None)
        self.assertEqual((recovered.status, recovered.scan_status), (ManualScanReport.STATUS_REJECTED, 'unverified'))
        self.assertEqual(self.task.status, ManualScanTask.STATUS_FAILED)

    def test_a_recovered_trivy_inventory_fails_with_the_inventory_reason(self):
        recovered = self._recover('Trivy', TRIVY_REPORT, INVENTORY)
        self.assertEqual((recovered.status, recovered.scan_status), (ManualScanReport.STATUS_REJECTED, 'inventory'))
        self.assertEqual(self.task.status, ManualScanTask.STATUS_FAILED)
        self.assertIn('component inventory', self.task.error)

    def test_the_live_view_says_inventory_and_the_stage_succeeded(self):
        self._start('Syft')
        self._delivered(self._post(SYFT_SBOM, exit_code=0))
        with self.app.test_request_context():
            answer = live.live_view(db.session, live.load_job(db.session, self.job.id),
                                    settings=ms.get_settings(self.app), client=None)
        stage = next(s for s in answer['stages'] if s.get('kind') == 'scanner')
        self.assertEqual(stage['state'], 'succeeded')
        report = stage['reports'][0]
        self.assertEqual((report['status'], report['scan_status']), ('imported', 'inventory'))
        self.assertTrue(report['import_id'])

    def test_the_live_sections_number_moves_with_the_receipts_word(self):
        self._start('Syft')
        self._delivered(self._post(SYFT_SBOM, exit_code=0))
        job = live.load_job(db.session, self.job.id)
        before = live.sections_of(job, job.tasks)
        job.tasks[0].reports[0].scan_status = 'ok'
        self.assertNotEqual(live.sections_of(job, job.tasks), before)

    def test_the_scan_page_labels_the_word(self):
        from services.locale_service import enum_label
        with self.app.test_request_context():
            self.assertEqual(enum_label('inventory', 'import_status'), 'inventory only')


if __name__ == '__main__':
    unittest.main()
