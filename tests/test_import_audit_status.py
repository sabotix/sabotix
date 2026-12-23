"""IMPORT-AUDIT-STATUS: an import's audit action says what happened to the upload, not only "ok or rejected".

Every CycloneDX SBOM a CI build uploads is a BOM with no `vulnerabilities` array: the import is stored (components
included) with status `unknown`, and it used to be audited as `api_reimport_rejected` (SIEM 5006) every time. Now:

- `ok` is `scan`; an inventory-only BOM is `inventory`; any other `unknown` is `unverified`; `incomplete` is `incomplete`;
  only `format_invalid` (the report is refused whole, nothing written) is `rejected`;
- each action has its own SIEM event id, and 5005/5006 are used by nothing else;
- the import itself is unchanged: same status, same stored components.

The end-to-end cases run through `ImportService` on PostgreSQL; the status table runs on its own.
"""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from app import create_app  # noqa: E402
from models import db  # noqa: E402
from models.dashboard import AuditLog  # noqa: E402
from services.import_service import ImportProvenance, ImportService, import_audit_suffix  # noqa: E402
from services.siem_service import AUDIT_EVENT_IDS  # noqa: E402
from tests import pg_support  # noqa: E402
from utils.audit import system_actor  # noqa: E402

COMPONENTS = [{'type': 'library', 'name': 'lodash', 'version': '4.17.21', 'purl': 'pkg:npm/lodash@4.17.21'},
              {'type': 'library', 'name': 'express', 'version': '4.19.2', 'purl': 'pkg:npm/express@4.19.2'}]


def _bom(**extra):
    return json.dumps({'specVersion': '1.5', 'version': 1, 'components': COMPONENTS, **extra}).encode()


SBOM = _bom(bomFormat='CycloneDX')                                         # no `vulnerabilities`: inventory only
SCAN = _bom(bomFormat='CycloneDX', vulnerabilities=[])                     # a vulnerability report, nothing found
NO_BOM_FORMAT = _bom(vulnerabilities=[])                                   # unknown, and not marked inventory
NOT_A_BOM = b'this is not json at all'                                     # not the scanner's format: refused


class AuditSuffixTableTest(unittest.TestCase):
    """The status-to-word table and the SIEM ids, without a database."""

    def test_every_status_has_its_word(self):
        inventory = {'inventory_only': True}
        cases = [('ok', None, 'scan'), ('legacy', None, 'scan'), ('unknown', inventory, 'inventory'),
                 ('unknown', None, 'unverified'), ('unknown', {'tool': 'x'}, 'unverified'),
                 ('incomplete', None, 'incomplete'), ('format_invalid', None, 'rejected'),
                 (None, None, 'unverified'), ('something_new', None, 'unverified')]
        for status, meta, word in cases:
            with self.subTest(status=status, meta=meta):
                self.assertEqual(import_audit_suffix(status, meta), word)

    def test_the_marker_changes_nothing_on_a_status_other_than_unknown(self):
        self.assertEqual(import_audit_suffix('ok', {'inventory_only': True}), 'scan')
        self.assertEqual(import_audit_suffix('format_invalid', {'inventory_only': True}), 'rejected')

    def test_each_action_has_its_own_siem_event_id(self):
        ids = {}
        for operation in ('import', 'reimport'):
            for word in ('scan', 'replay', 'rejected', 'inventory', 'unverified', 'incomplete'):
                action = f'api_{operation}_{word}'
                self.assertIn(action, AUDIT_EVENT_IDS)
                ids[action] = AUDIT_EVENT_IDS[action]
        self.assertEqual(len(set(ids.values())), len(ids))
        self.assertEqual(ids['api_import_rejected'], '5005')
        self.assertEqual(ids['api_reimport_rejected'], '5006')
        self.assertEqual(ids['api_reimport_inventory'], '5008')

    def test_the_audit_fields_name_the_action_and_keep_the_detail(self):
        from types import SimpleNamespace
        provenance = ImportProvenance(channel='api_v3', actor=system_actor('t'), executor_name='t',
                                      audit_namespace='api')
        row = SimpleNamespace(id=7, status='incomplete', scan_metadata=None, findings_new=2, findings_closed=0,
                              findings_reactivated=0)
        action, detail = ImportService._import_audit_fields(row, provenance=provenance, is_reimport=True,
                                                            scan_type='X', product_name='p')
        self.assertEqual(action, 'api_reimport_incomplete')
        self.assertIn('status=incomplete', detail)
        action, _ = ImportService._import_audit_fields(row, provenance=provenance, is_reimport=False,
                                                       scan_type='X', product_name='p', replay=True)
        self.assertEqual(action, 'api_import_replay')


class ImportAuditStatusTest(unittest.TestCase):
    """Through a real import with API provenance."""

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def upload(self, raw, *, reimport, build=None, scan_type='CycloneDX SBOM'):
        provenance = ImportProvenance(channel='api_v3', actor=system_actor('audit status test'),
                                      executor_name='test', audit_namespace='api')
        service = ImportService(db.session)
        method = service.reimport_scan if reimport else service.import_scan
        extra = {'commit_hash': build * 40, 'build_id': build} if build else {}
        return method(product_name='sbomproj', project_name='sbomproj', environment_name='main', scan_type=scan_type,
                      file_obj=io.BytesIO(raw), filename='bom.json', provenance=provenance, **extra)

    def audit_of(self, test_import):
        rows = (db.session.query(AuditLog).filter(AuditLog.target_type == 'test_import',
                                                  AuditLog.target_id == str(test_import.id)).all())
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_an_sbom_without_vulnerabilities_is_audited_as_inventory_not_rejected(self):
        from models.native import NativeScanComponent
        for reimport, action, event in ((False, 'api_import_inventory', '5007'),
                                        (True, 'api_reimport_inventory', '5008')):
            with self.subTest(reimport=reimport):
                imported = self.upload(SBOM, reimport=reimport, build='a' if reimport else 'b')
                self.assertEqual(imported.status, 'unknown')                  # the import itself is unchanged
                self.assertEqual(db.session.query(NativeScanComponent)
                                 .filter(NativeScanComponent.test_import_id == imported.id).count(), len(COMPONENTS))
                row = self.audit_of(imported)
                self.assertEqual(row.action, action)
                self.assertEqual(AUDIT_EVENT_IDS[row.action], event)
                self.assertIn('status=unknown', row.detail)

    def test_a_vulnerability_report_is_audited_as_scan(self):
        for reimport, action in ((False, 'api_import_scan'), (True, 'api_reimport_scan')):
            with self.subTest(reimport=reimport):
                imported = self.upload(SCAN, reimport=reimport, build='c' if reimport else 'd')
                self.assertEqual(imported.status, 'ok')
                row = self.audit_of(imported)
                self.assertEqual(row.action, action)
                self.assertEqual(AUDIT_EVENT_IDS[row.action], '5002' if reimport else '5001')

    def test_an_unknown_status_that_is_no_inventory_is_audited_as_unverified(self):
        imported = self.upload(NO_BOM_FORMAT, reimport=True)
        self.assertEqual(imported.status, 'unknown')
        self.assertFalse((imported.scan_metadata or {}).get('inventory_only'))
        row = self.audit_of(imported)
        self.assertEqual((row.action, AUDIT_EVENT_IDS[row.action]), ('api_reimport_unverified', '5010'))

    def test_a_refused_report_is_still_audited_as_rejected(self):
        from models.native import NativeFinding
        imported = self.upload(NOT_A_BOM, reimport=True)
        self.assertEqual(imported.status, 'format_invalid')
        self.assertEqual(db.session.query(NativeFinding).count(), 0)
        row = self.audit_of(imported)
        self.assertEqual((row.action, AUDIT_EVENT_IDS[row.action]), ('api_reimport_rejected', '5006'))
        again = self.upload(NOT_A_BOM, reimport=False)
        row = self.audit_of(again)
        self.assertEqual((row.action, AUDIT_EVENT_IDS[row.action]), ('api_import_rejected', '5005'))

    def test_a_replayed_scan_is_still_a_replay_and_an_sbom_is_never_replayed(self):
        """Only an `ok` import answers a retry from its stored row (unchanged); the replay keeps its own action."""
        first = self.upload(SCAN, reimport=True, build='e')
        replay = self.upload(SCAN, reimport=True, build='e')
        self.assertEqual(replay.id, first.id)
        actions = [r.action for r in db.session.query(AuditLog).filter(AuditLog.target_type == 'test_import',
                                                                        AuditLog.target_id == str(first.id))
                   .order_by(AuditLog.id)]
        self.assertEqual(actions, ['api_reimport_scan', 'api_reimport_replay'])
        sbom = self.upload(SBOM, reimport=True, build='f')
        again = self.upload(SBOM, reimport=True, build='f')
        self.assertNotEqual(again.id, sbom.id)
        self.assertEqual(self.audit_of(again).action, 'api_reimport_inventory')


if __name__ == '__main__':
    unittest.main()
