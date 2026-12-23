"""IAV-02 — POST /api/v3/import-scan/: contract, hierarchy rules, ordering, response."""
import io
import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

TOKEN = 'v3-test-token'
URL = '/api/v3/import-scan/'

TRIVY_ONE = json.dumps({
    'SchemaVersion': 2, 'ArtifactName': 'app:1.0', 'ArtifactType': 'container_image',
    'Results': [{'Target': 'app', 'Class': 'lang-pkgs', 'Vulnerabilities': [{
        'VulnerabilityID': 'CVE-2021-9999', 'PkgName': 'lodash', 'InstalledVersion': '1.0.0',
        'Severity': 'HIGH', 'Description': 'Test finding'}]}],
}).encode()
TRIVY_CLEAN = json.dumps({
    'SchemaVersion': 2, 'ArtifactName': 'app:1.1', 'ArtifactType': 'container_image', 'Results': [],
}).encode()


def _is_trivy(scan_type):
    return (scan_type or '').replace(' ', '').replace('-', '').replace('_', '').lower() == 'trivyscan'


def _sarif(driver):
    return json.dumps({'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': driver}}, 'results': []}]}).encode()


class APIv3ImportTestCase(unittest.TestCase):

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
        self.portfolio = NativeProduct(name='contoso')
        self.other_portfolio = NativeProduct(name='driftwood')
        db.session.add_all([self.portfolio, self.other_portfolio])
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    # -- helpers -------------------------------------------------------------

    def _fields(self, content=TRIVY_ONE, filename='trivy.json', **overrides):
        data = {
            'product_name': 'contoso',
            'project_name': 'contoso-anomaly-engine',
            'environment': 'Tag Release',
            'scan_type': 'Trivy Scan',
            'test_title': 'Trivy Container Scan',
            'service': 'anomaly-engine',
            'close_old_findings': 'true',
        }
        data.update(overrides)
        if 'scan_scope' not in overrides and _is_trivy(data.get('scan_type')):
            data['scan_scope'] = 'vuln,secret'  # P-11: a Trivy close declares the run's scanners
        data = {k: v for k, v in data.items() if v is not None}
        data['file'] = (io.BytesIO(content), filename)
        return data

    def _post(self, data, url=URL):
        return self.client.post(url, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {TOKEN}'})

    def _count(self, model):
        self.db.session.expire_all()
        return self.db.session.query(model).count()

    # -- contract ------------------------------------------------------------

    def test_happy_path_creates_project_environment_and_stream(self):
        resp = self._post(self._fields(build_id='101', commit_hash='a1b2c3d4'))
        self.assertEqual(resp.status_code, 201, resp.get_json())
        body = resp.get_json()
        self.assertEqual(body['product_id'], self.portfolio.id)
        self.assertEqual(body['scanner'], 'Trivy Scan')
        self.assertEqual(body['created'], {'project': True, 'environment': True, 'stream': True,
                                           'first_stream_in_environment': True,
                                           'first_stream_of_scan_type': True})
        self.assertEqual(body['run_ordering'], 'build_id')
        self.assertEqual(body['statistics']['new'], 1)
        self.assertEqual(body['statistics']['after']['total'], 1)
        self.assertEqual(body['close']['requested'], True)
        self.assertEqual(body['close']['closed'], 0)
        from models.native import NativeProject, NativeTestImport
        project = self.db.session.get(NativeProject, body['project_id'])
        self.assertEqual(project.prod_type_id, self.portfolio.id)
        self.assertEqual(self.db.session.get(NativeTestImport, body['import_id']).import_channel, 'api_v3')

    def test_a_value_error_returns_a_reference_not_its_text(self):
        """SEC-10 (7): only a ParseError (the client's own file) is returned as it is."""
        from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs
        with patch('routes.api_v3.run_import', side_effect=ValueError(f'invalid input for query: {FAKE_SECRET}')), \
             captured_logs() as logs:
            resp = self._post(self._fields())
        self.assertEqual(resp.status_code, 400)
        self.assertNotIn(FAKE_SECRET, resp.get_data(as_text=True))
        reference = assert_hidden(self, resp.get_json()['detail'], logs, contains='Import failed')
        self.assertEqual(resp.get_json()['correlation_id'], reference)

    def test_a_parse_error_still_describes_the_file(self):
        from services.parsers import ParseError
        with patch('routes.api_v3.run_import', side_effect=ParseError('not well-formed XML: line 3')):
            resp = self._post(self._fields())
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.get_json()['detail'], 'not well-formed XML: line 3')

    def test_unknown_and_renamed_fields_are_rejected_with_a_hint(self):
        resp = self._post(self._fields(engagement_name='Tag Release'))
        self.assertEqual(resp.status_code, 400)
        self.assertIn('environment', resp.get_json()['detail'])
        resp = self._post(self._fields(test_tittle='x'))
        self.assertEqual(resp.status_code, 400)
        self.assertIn('`test_title`', resp.get_json()['detail'])
        resp = self._post(self._fields(verified='true'))
        self.assertEqual(resp.status_code, 400)

    def test_missing_required_fields(self):
        resp = self._post(self._fields(service=None, close_old_findings=None))
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(sorted(resp.get_json()['missing_fields']), ['close_old_findings', 'service'])

    def test_report_sent_as_text_or_under_another_name_says_how_to_send_it(self):
        from models.native import NativeTest
        data = self._fields()
        data['file'] = 'trivy.json'  # curl -F file=trivy.json, without the @
        resp = self._post(data)
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.get_json()['field'], 'file')
        self.assertIn('-F file=@', resp.get_json()['detail'])
        data = self._fields()
        data['report'] = data.pop('file')
        resp = self._post(data)
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.get_json()['unknown_fields'], ['report'])
        self.assertIn('`file`', resp.get_json()['detail'])
        self.assertEqual(self._count(NativeTest), 0)

    def test_malformed_values_are_422(self):
        for field, value in (('close_old_findings', '1'), ('do_not_reactivate', 'yes'),
                             ('minimum_severity', 'hgh'), ('build_id', 'mscan-1'), ('commit_hash', 'zzz')):
            resp = self._post(self._fields(**{field: value}))
            self.assertEqual(resp.status_code, 422, (field, resp.get_json()))
            self.assertEqual(resp.get_json().get('field'), field)
        resp = self._post(self._fields(minimum_severity='high'))
        self.assertEqual(resp.status_code, 201, resp.get_json())

    # -- hierarchy -----------------------------------------------------------

    def test_unknown_product_is_refused_and_nothing_is_created(self):
        from models.native import NativeProduct, NativeProject, NativeScanTool
        before = (self._count(NativeProduct), self._count(NativeProject))
        resp = self._post(self._fields(product_name='contosot'))
        self.assertEqual(resp.status_code, 422)
        self.assertIn('contoso', resp.get_json()['detail'])
        self.assertIn('Project management > New Product', resp.get_json()['detail'])
        self.assertEqual(resp.get_json()['field'], 'product_name')
        self.assertEqual((self._count(NativeProduct), self._count(NativeProject)), before)

    def test_project_in_another_product_is_not_moved(self):
        self.assertEqual(self._post(self._fields()).status_code, 201)
        resp = self._post(self._fields(product_name='driftwood'))
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.get_json()['current_product'], 'contoso')
        from models.native import NativeProject
        self.db.session.expire_all()
        project = self.db.session.query(NativeProject).filter_by(name='contoso-anomaly-engine').one()
        self.assertEqual(project.prod_type_id, self.portfolio.id)

    def test_similar_environment_name_warns(self):
        self._post(self._fields(environment='Development'))
        resp = self._post(self._fields(environment='Developmnet'))
        self.assertEqual(resp.status_code, 201)
        body = resp.get_json()
        self.assertTrue(body['created']['environment'])
        self.assertTrue(any('Development' in w for w in body['warnings']), body['warnings'])

    def test_repository_url_is_set_once_and_never_overwritten(self):
        from models.native import NativeEnvironment
        resp = self._post(self._fields(repository_url='https://gitlab.example/contoso/engine'))
        env_id = resp.get_json()['environment_id']
        resp = self._post(self._fields(repository_url='https://gitlab.example/other/repo'))
        self.assertTrue(any('repository_url' in w for w in resp.get_json()['warnings']))
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeEnvironment, env_id).source_code_management_uri,
                         'https://gitlab.example/contoso/engine')

    # -- scanner catalog -----------------------------------------------------

    def test_scanner_spelling_is_tolerated_and_unknown_is_refused(self):
        from models.native import NativeScanTool
        resp = self._post(self._fields(scan_type='trivy-scan'))
        self.assertEqual(resp.status_code, 201, resp.get_json())
        self.assertEqual(resp.get_json()['scanner'], 'Trivy Scan')
        tools = self._count(NativeScanTool)
        resp = self._post(self._fields(scan_type='Trivy Scn'))
        self.assertEqual(resp.status_code, 422)
        self.assertIn('Trivy Scan', resp.get_json()['detail'])
        self.assertEqual(self._count(NativeScanTool), tools)

    def test_generic_sarif_is_attributed_by_driver(self):
        resp = self._post(self._fields(content=_sarif('Semgrep OSS'), filename='r.sarif', scan_type='SARIF',
                                       test_title='Semgrep Code Scan'))
        self.assertEqual(resp.status_code, 201, resp.get_json())
        self.assertEqual(resp.get_json()['scanner'], 'Semgrep')
        resp = self._post(self._fields(content=_sarif('CodeQL'), filename='r.sarif', scan_type='SARIF',
                                       test_title='CodeQL Scan'))
        self.assertEqual(resp.status_code, 422)
        self.assertIn('Settings › Parsers', resp.get_json()['detail'])

    def test_named_sarif_scanner_must_match_the_file(self):
        from services import scanner_catalog_service as catalog
        catalog.create_entry(self.db.session, name='CodeQL', parser_key='SARIF', sarif_drivers=['CodeQL'])
        self.db.session.commit()
        resp = self._post(self._fields(content=_sarif('CodeQL'), filename='r.sarif', scan_type='Semgrep',
                                       test_title='Code Scan'))
        self.assertEqual(resp.status_code, 422)
        self.assertIn('CodeQL', resp.get_json()['detail'])

    # -- v2 → v3 ---------------------------------------------------------------

    def test_v2_stream_continues_under_v3(self):
        v2 = {
            'product_type_name': 'contoso', 'product_name': 'contoso-anomaly-engine',
            'engagement_name': 'Tag Release', 'scan_type': 'Trivy Scan',
            'test_title': 'Trivy Container Scan', 'service': 'anomaly-engine', 'build_id': '1',
            'file': (io.BytesIO(TRIVY_ONE), 'trivy.json'),
        }
        resp = self._post(v2, url='/api/v2/reimport-scan/')
        self.assertEqual(resp.status_code, 201, resp.get_json())
        env_id = resp.get_json()['environment_id']
        resp = self._post(self._fields(build_id='2'))
        self.assertEqual(resp.status_code, 201, resp.get_json())
        body = resp.get_json()
        self.assertEqual(body['environment_id'], env_id)
        self.assertEqual(body['created'], {'project': False, 'environment': False, 'stream': False,
                                           'first_stream_in_environment': False,
                                           'first_stream_of_scan_type': False})
        self.assertEqual(body['statistics']['new'], 0)
        self.assertEqual(body['statistics']['untouched'], 1)

    # -- ordering and closing (K14) --------------------------------------------

    def test_same_day_rescan_without_build_id_closes_under_v3(self):
        self._post(self._fields())
        resp = self._post(self._fields(content=TRIVY_CLEAN, scan_scope='vuln'))
        body = resp.get_json()
        self.assertEqual(resp.status_code, 201, body)
        self.assertEqual(body['run_ordering'], 'arrival')
        self.assertEqual(body['close'], {'requested': True, 'performed': True, 'closed': 1, 'skipped_reason': None})
        self.assertEqual(body['statistics']['after']['total'], 0)

    def test_v2_keeps_the_strict_rule(self):
        v2 = lambda content, extra=None: {
            'product_type_name': 'contoso', 'product_name': 'v2-project', 'engagement_name': 'Tag Release',
            'scan_type': 'Trivy Scan', 'test_title': 'Trivy Container Scan', 'service': 'svc',
            'scan_scope': 'vuln', 'file': (io.BytesIO(content), 'trivy.json'), **(extra or {})}
        self._post(v2(TRIVY_ONE), url='/api/v2/reimport-scan/')
        resp = self._post(v2(TRIVY_CLEAN), url='/api/v2/reimport-scan/')
        body = resp.get_json()
        self.assertEqual(body['statistics']['closed'], 0)
        self.assertTrue(body['close_skip_reason'].startswith('run_unordered'), body['close_skip_reason'])

    def test_mixed_ordering_does_not_close(self):
        self._post(self._fields(build_id='5'))
        body = self._post(self._fields(content=TRIVY_CLEAN, scan_scope='vuln')).get_json()
        self.assertEqual(body['close']['closed'], 0)
        self.assertFalse(body['close']['performed'])
        self.assertTrue(body['close']['skipped_reason'].startswith('run_unknown'), body['close'])

    def test_close_not_requested_is_reported(self):
        body = self._post(self._fields(close_old_findings='false')).get_json()
        self.assertFalse(body['close']['performed'])
        self.assertTrue(body['close']['skipped_reason'].startswith('not_requested'))

    def test_trivy_close_needs_a_declared_scope(self):
        from models.native import NativeTest
        resp = self._post(self._fields(scan_scope=None))
        self.assertEqual(resp.status_code, 422)
        body = resp.get_json()
        self.assertEqual(body['field'], 'scan_scope')
        self.assertEqual(body['accepted'], ['vuln', 'secret', 'license', 'misconfig', 'rbac'])
        self.assertIn('scan_scope=vuln,secret', body['detail'])
        self.assertEqual(self._count(NativeTest), 0)
        # Without close_old_findings nothing can be closed, so no scope is needed.
        resp = self._post(self._fields(scan_scope=None, close_old_findings='false'))
        self.assertEqual(resp.status_code, 201, resp.get_json())

    def test_declared_scope_closes_a_clean_trivy_report(self):
        self._post(self._fields(build_id='7'))
        body = self._post(self._fields(content=TRIVY_CLEAN, build_id='8', scan_scope='vuln,secret')).get_json()
        self.assertTrue(body['close']['performed'], body['close'])
        self.assertEqual(body['close']['closed'], 1)

    def test_a_trivy_k8s_report_imports_and_rbac_closes_misconfigurations(self):
        """PARSE-12: a cluster report under `Trivy Scan`, one Project per cluster (K1 a). `trivy k8s`'s default
        scanners are `vuln,misconfig,secret,rbac`; `rbac` names the misconfiguration class."""
        from tests import parser_fixtures as fx
        cluster = dict(project_name='platform-kind-parse12', environment='kind-parse12',
                       test_title='Trivy Kubernetes Scan', service='kind-parse12', filename='k8s.json')
        first = self._post(self._fields(content=fx.read_fixture('Trivy Scan', 'k8s-resources.json'), build_id='1',
                                        scan_scope='vuln,misconfig,secret,rbac', **cluster))
        self.assertEqual(first.status_code, 201, first.get_json())
        body = first.get_json()
        self.assertEqual(body['scan_status'], 'ok', body)
        self.assertEqual(body['statistics']['new'], 11)

        # K4: an image Trivy could not pull leaves the report incomplete, so it closes nothing.
        failed = self._post(self._fields(content=fx.read_fixture('Trivy Scan', 'k8s-resource-error.json'),
                                         build_id='2', scan_scope='vuln,misconfig,secret,rbac', **cluster)).get_json()
        self.assertEqual(failed['scan_status'], 'unknown', failed)
        self.assertFalse(failed['close']['performed'])
        self.assertTrue(failed['close']['skipped_reason'].startswith('report_incomplete'), failed['close'])
        self.assertIn('payments/Deployment/worker', failed['diagnostics'] or '')

        # A clean cluster declared as `rbac` alone closes the six misconfigurations and nothing else.
        clean = self._post(self._fields(content=fx.read_fixture('Trivy Scan', 'empty-k8s-resources.json'),
                                        build_id='3', scan_scope='rbac', **cluster)).get_json()
        self.assertEqual(clean['scan_status'], 'ok', clean)
        self.assertTrue(clean['close']['performed'], clean['close'])
        self.assertEqual(clean['close']['closed'], 6)
        self.assertEqual(clean['statistics']['after']['total'], 5)

    def test_unknown_scope_value_and_scope_on_other_scanners_are_refused(self):
        from models.native import NativeTest
        for scope in ('vuln,secrets', ',,'):
            resp = self._post(self._fields(scan_scope=scope))
            self.assertEqual(resp.status_code, 422, scope)
            self.assertEqual(resp.get_json()['field'], 'scan_scope')
        self.assertIn("'secrets'", self._post(self._fields(scan_scope='vuln,secrets')).get_json()['detail'])
        resp = self._post(self._fields(content=b'', filename='th.json', scan_type='Trufflehog Scan',
                                       test_title='Secrets Scan', close_old_findings='false', scan_scope='secret'))
        self.assertEqual(resp.status_code, 422)
        self.assertIn('only to Trivy', resp.get_json()['detail'])
        self.assertEqual(self._count(NativeTest), 0)

    def test_arrival_ordering_can_be_switched_off(self):
        from models.dashboard import SystemSetting
        self.db.session.add(SystemSetting(key='IMPORT_V3_ARRIVAL_ORDERING', value='false'))
        self.db.session.commit()
        self._post(self._fields())
        body = self._post(self._fields(content=TRIVY_CLEAN, scan_scope='vuln')).get_json()
        self.assertEqual(body['close']['closed'], 0)
        self.assertTrue(body['close']['skipped_reason'].startswith('run_unordered'), body['close'])

    # -- scanner verification (K8) ---------------------------------------------

    def test_trufflehog_verified_secret_is_verified_by_the_scanner(self):
        line = json.dumps({'DetectorName': 'AWS', 'Verified': True, 'Raw': 'AKIAEXAMPLEEXAMPLE',
                           'SourceMetadata': {'Data': {'Filesystem': {'file': 'app/settings.py', 'line': 3}}}})
        resp = self._post(self._fields(content=line.encode(), filename='th.json', scan_type='Trufflehog Scan',
                                       test_title='Secrets Scan', close_old_findings='false'))
        self.assertEqual(resp.status_code, 201, resp.get_json())
        from models.native import NativeFinding
        finding = self.db.session.query(NativeFinding).one()
        self.assertTrue(finding.verified)
        self.assertEqual(finding.verified_source, 'scanner')


if __name__ == '__main__':
    unittest.main()
