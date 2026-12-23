"""SCAN-VER: scanner versions come from one place and a report can name them.

1. The per-scanner default images (`DEFAULT_IMAGE_BY_SCANNER`: Trivy 0.58, OSV-Scanner 1.9, Syft 1.18 ...) never ran:
   every scanner runs from the runner image (`k8s_scan_job_service.agent_image`), and a dispatch overwrites the task's
   image with it. They only recorded a wrong "catalog" image. They are gone; an operator's `MANUAL_SCAN_IMAGE__<X>`
   still works as a catalog note.
2. A manual scan's scanner version is the runner image's (`TRIVY_VERSION` ... sent as `scanner_version`); 'unknown' is
   not a version.
3. A v3 upload may send `scanner_version`; it is stored as the scan's `tool_version` when the report names none.
"""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services.parsers import scan_meta
from tests import pg_support
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOKEN = 'scanver-test-token'
URL = '/api/v3/import-scan/'
TRIVY_REPORT = json.dumps({
    'SchemaVersion': 2, 'ArtifactName': 'app:1.0', 'ArtifactType': 'container_image',
    'Results': [{'Target': 'app', 'Class': 'lang-pkgs', 'Vulnerabilities': [{
        'VulnerabilityID': 'CVE-2021-9999', 'PkgName': 'lodash', 'InstalledVersion': '1.0.0',
        'Severity': 'HIGH', 'Description': 'Test finding'}]}],
}).encode()


class _Service:
    """What `ManualScanSettings` reads settings through: key -> value, the default when absent."""

    def __init__(self, values=None):
        self.values = values or {}

    def get(self, key, default=None):
        return self.values.get(key, default)


class DefaultImagesTest(unittest.TestCase):

    def test_there_is_no_built_in_catalog_image(self):
        from services import manual_scan_service as ms
        self.assertFalse(hasattr(ms, 'DEFAULT_IMAGE_BY_SCANNER'))
        settings = ms.ManualScanSettings(_Service())
        for scanner in ('Trivy', 'Semgrep', 'OSV-Scanner', 'Syft', 'Dependency-Check', 'Trivy Image'):
            self.assertEqual(settings.image_for(scanner), '', scanner)
            self.assertEqual(settings.image_digest_for(scanner), '', scanner)

    def test_an_operators_per_scanner_image_is_still_read(self):
        from services import manual_scan_service as ms
        digest = 'sha256:' + 'b' * 64
        settings = ms.ManualScanSettings(_Service({'MANUAL_SCAN_IMAGE__OSV-SCANNER': ' registry.example/osv:2.6.0 ',
                                                   'MANUAL_SCAN_IMAGE_DIGEST__OSV-SCANNER': digest}))
        self.assertEqual(settings.image_for('OSV-Scanner'), 'registry.example/osv:2.6.0')
        self.assertEqual(settings.image_digest_for('OSV-Scanner'), digest)
        self.assertEqual(settings.image_for('Trivy'), '')

    def test_no_source_names_an_old_scanner_image(self):
        with open(os.path.join(ROOT, 'services', 'manual_scan_service.py'), encoding='utf-8') as handle:
            source = handle.read()
        for old in ('aquasec/trivy:0.58.0', 'osv-scanner:v1.9.1', 'anchore/syft:v1.18.1', 'semgrep/semgrep:1.95.0'):
            self.assertNotIn(old, source)


class EnqueueWithoutCatalogImageTest(ManualScanTestBase):

    def test_a_scan_queues_without_a_per_scanner_image_and_names_the_runner_image_at_dispatch(self):
        from models import db
        from models.manual_scan import ManualScanJob
        from services import scan_runner_service as runner
        self.enable_manual_scans()
        job = self.enqueue()
        task = job.tasks[0]
        self.assertIsNone(task.image)
        self.assertIsNone(task.image_digest)
        self.assertEqual(job.config_snapshot['images']['Trivy']['image'], '')
        client = self.k8s_client(FakeK8sTransport())
        self.assertTrue(runner.dispatch_job(db.session, job, k8s_client=client)['dispatched'])
        db.session.expire_all()
        entry = db.session.get(ManualScanJob, job.id).config_snapshot['images']['Trivy']
        self.assertEqual(entry['digest'], 'sha256:' + 'a' * 64)
        self.assertTrue(entry['image'].endswith('/secops/scan-runner'))
        self.assertNotIn('catalog_image', entry)


class ManualScanVersionTest(unittest.TestCase):

    def test_unknown_is_not_a_version(self):
        from services.manual_scan_callback_service import recordable_scanner_version as recordable
        self.assertEqual(recordable('0.74.0'), '0.74.0')
        self.assertEqual(recordable('  1.177.0 '), '1.177.0')
        self.assertEqual(recordable('x' * 150), 'x' * 100)
        for nothing in (None, '', '  ', 'unknown', 'Unknown'):
            self.assertIsNone(recordable(nothing), repr(nothing))

    def test_the_runner_sends_the_version_its_image_pins(self):
        with open(os.path.join(ROOT, 'scan-runner', 'runner.py'), encoding='utf-8') as handle:
            runner_source = handle.read()
        with open(os.path.join(ROOT, 'scan-runner', 'Dockerfile'), encoding='utf-8') as handle:
            dockerfile = handle.read()
        self.assertIn("'scanner_version': os.environ.get(version_env[args.scanner], 'unknown')", runner_source)
        for variable in ('TRIVY_VERSION', 'SEMGREP_VERSION', 'OSV_SCANNER_VERSION', 'SYFT_VERSION',
                         'DEPENDENCY_CHECK_VERSION'):
            self.assertIn(f'{variable}=${{{variable}}}', dockerfile, f'{variable} is not exported to the image')


class DeclaredVersionTest(unittest.TestCase):

    def test_bounds_and_characters(self):
        problem = scan_meta.declared_version_problem
        for fine in (None, '', '   ', '0.74.0', 'v1.52.0', '1.177.0+build.3', '12.2.2-rc1', '2:1.0~beta', 'a' * 50):
            self.assertIsNone(problem(fine), repr(fine))
        for bad in ('a' * 51, '0.74 .0', '$(id)', '0.74\n1', '-1.0', '.1', '1.0;rm', '<b>1</b>', '1.0\x00', 'sürüm'):
            self.assertIsNotNone(problem(bad), repr(bad))

    def test_it_fills_the_gap_and_never_replaces_the_reports_own(self):
        self.assertEqual(scan_meta.with_declared({'artifact_name': 'app'}), {'artifact_name': 'app'})
        with scan_meta.declared_tool_version('0.74.0'):
            self.assertEqual(scan_meta.with_declared(None), {'tool_version': '0.74.0'})
            self.assertEqual(scan_meta.with_declared({'artifact_name': 'app'}),
                             {'artifact_name': 'app', 'tool_version': '0.74.0'})
            own = {'tool_version': '1.95.0'}
            self.assertIs(scan_meta.with_declared(own), own)
        self.assertIsNone(scan_meta.with_declared(None))            # leaves with the block

    def test_a_bad_value_is_ignored_by_the_import_itself(self):
        with scan_meta.declared_tool_version('0.74 .0'):
            self.assertIsNone(scan_meta.with_declared(None))

    def test_the_contract_documents_the_field(self):
        from services.api_v3_contract import openapi
        text = json.dumps(openapi(server_url='https://dash.example', version='9'))
        self.assertIn('scanner_version', text)
        self.assertIn('"maxLength": 50', text)


class V3UploadTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['API_KEY'] = TOKEN
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from models.native import NativeProduct
        self.db = db
        db.session.add(NativeProduct(name='contoso'))
        db.session.commit()
        self.build = 100

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    def _upload(self, **extra):
        self.build += 1
        data = {
            'product_name': 'contoso', 'project_name': 'contoso-anomaly-engine', 'environment': 'Tag Release',
            'scan_type': 'Trivy Scan', 'test_title': 'Trivy Container Scan', 'service': 'anomaly-engine',
            'close_old_findings': 'true', 'scan_scope': 'vuln,secret',
            'build_id': str(self.build), 'commit_hash': f'a1b2c3d{self.build}',
            'file': (io.BytesIO(TRIVY_REPORT), 'trivy.json'),
        }
        data.update(extra)
        return self.client.post(URL, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {TOKEN}'})

    def _metadata(self, response):
        from models.native import NativeTestImport
        self.assertEqual(response.status_code, 201, response.get_json())
        self.db.session.expire_all()
        return self.db.session.get(NativeTestImport, response.get_json()['import_id']).scan_metadata or {}

    def test_the_version_is_stored_as_the_scans_tool_version(self):
        meta = self._metadata(self._upload(scanner_version='0.74.0'))
        self.assertEqual(meta['tool_version'], '0.74.0')
        self.assertEqual(meta['artifact_name'], 'app:1.0')          # what the parser read is still there

    def test_without_the_field_nothing_is_recorded_as_before(self):
        self.assertNotIn('tool_version', self._metadata(self._upload()))
        self.assertNotIn('tool_version', self._metadata(self._upload(scanner_version='  ')))

    def test_the_test_version_is_not_the_scanner_version(self):
        from models.native import NativeTest, NativeTestImport
        response = self._upload(scanner_version='0.74.0', version='2.3.4')
        self.assertEqual(response.status_code, 201, response.get_json())
        self.db.session.expire_all()
        imp = self.db.session.get(NativeTestImport, response.get_json()['import_id'])
        self.assertEqual(self.db.session.get(NativeTest, imp.test_id).version, '2.3.4')
        self.assertEqual(imp.scan_metadata['tool_version'], '0.74.0')

    def test_a_bad_version_is_refused_before_anything_is_written(self):
        from models.native import NativeTestImport
        for bad in ('a' * 51, '0.74 .0', '$(id)', '0.74\n1', '-1.0'):
            response = self._upload(scanner_version=bad)
            self.assertEqual(response.status_code, 422, bad)
            self.assertEqual(response.get_json().get('field'), 'scanner_version', bad)
            self.assertNotIn(bad, json.dumps(response.get_json()))
        self.assertEqual(self.db.session.query(NativeTestImport).count(), 0)

    def test_the_longest_version_is_accepted(self):
        self.assertEqual(self._metadata(self._upload(scanner_version='1' * 50))['tool_version'], '1' * 50)

    def test_the_report_names_the_scanner_with_its_version(self):
        from services.scan_report_service import scanner_summary
        meta = self._metadata(self._upload(scanner_version='0.74.0'))
        self.assertEqual(scanner_summary([{'tool': 'Trivy Scan', 'meta': meta}]), ['Trivy Scan 0.74.0'])
        unversioned = self._metadata(self._upload())
        self.assertEqual(scanner_summary([{'tool': 'Trivy Scan', 'meta': unversioned}]), ['Trivy Scan'])


if __name__ == '__main__':
    unittest.main()
