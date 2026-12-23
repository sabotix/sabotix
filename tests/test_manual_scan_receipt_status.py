"""MS-RECEIPT-STATUS: a manual scan receipt's `scan_status` says what the import's audit action says.

0.8.26 named the audit words by import status (`import_service.import_audit_suffix`): a clean scan `scan`, a stored SBOM
`inventory`, a status nobody could vouch for `unverified`, a run that did not finish `incomplete`, and only a refused
upload `rejected`. The receipt used to say `rejected` for everything but `ok`. It now reads the same table
(`manual_scan_callback_service.receipt_scan_status`; the clean word stays `ok`, the contract's own):

| import status                      | audit word   | receipt `scan_status` |
|------------------------------------|--------------|-----------------------|
| `ok`                               | `scan`       | `ok`                  |
| `unknown` + `inventory_only`       | `inventory`  | `inventory`           |
| `unknown` (no marker), a new word  | `unverified` | `unverified`          |
| `incomplete`                       | `incomplete` | `incomplete`          |
| `format_invalid` (refused)         | `rejected`   | `rejected`            |

What the receipt's own `status` (`rejected`, the task failing) does with a non-`ok` import is unchanged. The callback
answer carries the same word, and the scan page prints it through the `import_status` labels.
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
from services import scan_runner_service as runner
from services.import_service import AUDIT_SUFFIX_BY_STATUS, import_audit_suffix
from tests.manual_scan_test_utils import TRIVY_REPORT, FakeK8sTransport, ManualScanTestBase

INVENTORY = {'inventory_only': True}
#: (import status, stored scan metadata, the audit word, the receipt's word)
TABLE = [
    ('ok', None, 'scan', 'ok'),
    ('ok', INVENTORY, 'scan', 'ok'),
    ('unknown', INVENTORY, 'inventory', 'inventory'),
    ('unknown', None, 'unverified', 'unverified'),
    ('unknown', {'tool': 'x'}, 'unverified', 'unverified'),
    ('incomplete', None, 'incomplete', 'incomplete'),
    ('incomplete', INVENTORY, 'incomplete', 'incomplete'),
    ('format_invalid', None, 'rejected', 'rejected'),
    ('something_new', None, 'unverified', 'unverified'),
    (None, None, 'unverified', 'unverified'),
]


class ReceiptStatusTableTest(unittest.TestCase):

    def test_the_receipt_says_what_the_audit_word_says(self):
        for status, meta, audit_word, receipt_word in TABLE:
            with self.subTest(status=status, meta=meta):
                self.assertEqual(import_audit_suffix(status, meta), audit_word)
                self.assertEqual(callback.receipt_scan_status(status, meta), receipt_word)

    def test_only_a_refused_upload_is_rejected(self):
        words = {callback.receipt_scan_status(status, meta) for status, meta, _a, _r in TABLE}
        self.assertEqual(words, {'ok', 'inventory', 'unverified', 'incomplete', 'rejected'})
        for status in set(AUDIT_SUFFIX_BY_STATUS) | {'unknown'}:
            if status != 'format_invalid':
                self.assertNotEqual(callback.receipt_scan_status(status, INVENTORY), 'rejected', status)

    def test_a_word_fits_the_column(self):
        from models.manual_scan import ManualScanReport as Report
        width = Report.scan_status.type.length
        for _status, _meta, _audit, word in TABLE:
            self.assertLessEqual(len(word), width)


class ReceiptStatusFlowTest(ManualScanTestBase):
    """The callback end to end, minus the cluster (the harness of `test_manual_scan_phase03_callback`)."""

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        self.job = self.enqueue(scope_paths='services/api')
        result = runner.dispatch_job(db.session, self.job, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        self.task = self.job.tasks[0]

    def _post(self, payload, **fields):
        token = self.transport.secret_data(f'mscan-callback-{self.job.id}-{self.job.attempt}')['token']
        fields.setdefault('attempt', self.task.attempt)
        fields.setdefault('report_kind', 'trivy_report')
        fields.setdefault('checksum_sha256', hashlib.sha256(payload).hexdigest())
        return self.client.post(self.report_url(self.job.id, self.task.id), data=self.multipart(payload, **fields),
                                headers={'Authorization': f'Bearer {token}'}, content_type='multipart/form-data')

    def _delivered(self, response):
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        body = response.get_json()
        return body, db.session.get(ManualScanReport, body['receipt_id'])

    def test_a_clean_report_is_ok(self):
        body, receipt = self._delivered(self._post(TRIVY_REPORT, exit_code=0))
        self.assertEqual((body['scan_status'], receipt.scan_status), ('ok', 'ok'))
        self.assertEqual(receipt.status, ManualScanReport.STATUS_IMPORTED)

    def test_a_refused_upload_is_rejected(self):
        body, receipt = self._delivered(self._post(b'{"not": "trivy"'))
        self.assertEqual((body['scan_status'], receipt.scan_status), ('rejected', 'rejected'))
        self.assertEqual(receipt.status, ManualScanReport.STATUS_REJECTED)

    def _stored_but_not_ok(self, status, meta, word):
        fake = SimpleNamespace(id=None, status=status, scan_metadata=meta, diagnostics='the parser says so',
                               findings_new=0, findings_closed=0, findings_reactivated=0)
        with patch.object(callback, '_import_payload', return_value=fake):
            body, receipt = self._delivered(self._post(b'{"a stored report": true}', exit_code=0))
        self.assertEqual((body['scan_status'], receipt.scan_status), (word, word))
        # What the receipt's own status and the task do with an import that is not `ok` is unchanged.
        self.assertEqual(receipt.status, ManualScanReport.STATUS_REJECTED)
        self.assertEqual(receipt.error, 'the parser says so')
        self.assertEqual(self.task.status, ManualScanTask.STATUS_FAILED)

    def test_a_stored_sbom_is_inventory(self):
        self._stored_but_not_ok('unknown', INVENTORY, 'inventory')

    def test_an_unmarked_unknown_import_is_unverified(self):
        self._stored_but_not_ok('unknown', None, 'unverified')

    def test_an_unfinished_run_is_incomplete(self):
        self._stored_but_not_ok('incomplete', None, 'incomplete')

    def test_a_recovered_receipt_uses_the_same_words(self):
        body, receipt = self._delivered(self._post(TRIVY_REPORT, exit_code=0))
        import_row = db.session.get(NativeTestImport, body['import_id'])
        for status, meta, word in (('unknown', INVENTORY, 'inventory'), ('unknown', None, 'unverified'),
                                   ('incomplete', None, 'incomplete'), ('format_invalid', None, 'rejected'),
                                   ('ok', None, 'ok')):
            with self.subTest(status=status, meta=meta):
                db.session.query(ManualScanReport).filter_by(task_id=self.task.id).delete()
                import_row.status, import_row.scan_metadata = status, meta
                db.session.commit()
                self.assertTrue(callback.recover_missing_receipt(db.session, self.job, self.task))
                recovered = db.session.query(ManualScanReport).filter_by(task_id=self.task.id).one()
                self.assertEqual(recovered.scan_status, word)

    def test_the_scan_page_has_a_label_for_every_word(self):
        """The scan page prints `scan_status` through the `import_status` labels (a word without one would show raw).
        The live view, the job view and the API read the receipt's own `status`, not this word."""
        from services.locale_service import enum_label
        with self.app.test_request_context():
            self.assertEqual(enum_label('inventory', 'import_status'), 'inventory only')
            self.assertEqual(enum_label('unverified', 'import_status'), 'unverified')
            self.assertEqual(enum_label('rejected', 'import_status'), 'rejected')
            self.assertEqual(enum_label('incomplete', 'import_status'), 'incomplete')
            self.assertEqual(enum_label('ok', 'import_status'), 'ok')


if __name__ == '__main__':
    unittest.main()
