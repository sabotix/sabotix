"""`created.first_stream_in_environment` and `would_create.first_stream_in_environment` (v3 upload and preflight).

The CI template counts a new stream in a Project and Environment that already existed as a drifted stream field. A
Project and Environment that repository discovery created before the first upload read as existing, so their first
upload looked like drift. The flag says the stream is the first one the Environment ever had.
"""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

TOKEN = 'v3-first-stream-token'
URL = '/api/v3/import-scan/'
PREFLIGHT = '/api/v3/import-scan/preflight/'

TRIVY_ONE = json.dumps({
    'SchemaVersion': 2, 'ArtifactName': 'app:1.0', 'ArtifactType': 'container_image',
    'Results': [{'Target': 'app', 'Class': 'lang-pkgs', 'Vulnerabilities': [{
        'VulnerabilityID': 'CVE-2021-9999', 'PkgName': 'lodash', 'InstalledVersion': '1.0.0',
        'Severity': 'HIGH', 'Description': 'Test finding'}]}],
}).encode()
SEMGREP_SARIF = json.dumps({'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'Semgrep OSS'}},
                                                          'results': []}]}).encode()


class FirstStreamInEnvironmentTest(unittest.TestCase):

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
        db.session.add(self.portfolio)
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    def _fields(self, with_file=True, **overrides):
        data = {'product_name': 'contoso', 'project_name': 'contoso-anomaly-engine', 'environment': 'Tag Release',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy Container Scan', 'service': 'anomaly-engine',
                'close_old_findings': 'true', 'scan_scope': 'vuln,secret'}
        data.update(overrides)
        data = {k: v for k, v in data.items() if v is not None}
        if with_file:
            data['file'] = (io.BytesIO(TRIVY_ONE), 'trivy.json')
        return data

    def _post(self, data, url=URL):
        return self.client.post(url, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {TOKEN}'})

    def _upload(self, **overrides):
        resp = self._post(self._fields(**overrides))
        self.assertEqual(resp.status_code, 201, resp.get_json())
        return resp.get_json()

    def _semgrep(self, **overrides):
        data = self._fields(scan_type='SARIF', scan_scope=None, test_title='Semgrep Code Scan', **overrides)
        data['file'] = (io.BytesIO(SEMGREP_SARIF), 'r.sarif')
        resp = self._post(data)
        self.assertEqual(resp.status_code, 201, resp.get_json())
        return resp.get_json()

    def _would_create(self, **overrides):
        resp = self._post(self._fields(with_file=False, **overrides), PREFLIGHT)
        self.assertEqual(resp.status_code, 200, resp.get_json())
        return resp.get_json()['would_create']

    def _discovered_environment(self):
        """The Project and Environment repository discovery makes: they exist, no test has run in them."""
        from models.native import NativeEnvironment, NativeProject
        project = NativeProject(name='contoso-anomaly-engine', prod_type_id=self.portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=project.id)
        self.db.session.add(env)
        self.db.session.commit()
        return env.id

    # -- upload ----------------------------------------------------------------------------------------------------

    def test_first_stream_in_a_fresh_environment_is_flagged(self):
        created = self._upload()['created']
        self.assertEqual(created, {'project': True, 'environment': True, 'stream': True,
                                   'first_stream_in_environment': True,
                                   'first_stream_of_scan_type': True})

    def test_first_stream_in_a_discovered_environment_is_flagged_though_it_already_existed(self):
        """The incident: project and environment exist, so the template's drift rule would have fired."""
        env_id = self._discovered_environment()
        body = self._upload()
        self.assertEqual(body['environment_id'], env_id)
        self.assertEqual(body['created'], {'project': False, 'environment': False, 'stream': True,
                                           'first_stream_in_environment': True,
                                           'first_stream_of_scan_type': True})

    def test_second_stream_in_the_same_environment_is_not_first(self):
        self._upload()
        created = self._upload(test_title='Trivy Container Scan (arm64)')['created']
        self.assertTrue(created['stream'])
        self.assertFalse(created['first_stream_in_environment'])

    def test_a_stream_beside_another_scanners_stream_is_not_first(self):
        self._semgrep()
        created = self._upload()['created']
        self.assertTrue(created['stream'])
        self.assertFalse(created['environment'])
        self.assertFalse(created['first_stream_in_environment'])

    def test_a_later_upload_to_an_existing_stream_creates_no_stream(self):
        self._upload(build_id='1', commit_hash='a1b2c3d4')
        created = self._upload(build_id='2', commit_hash='b1b2c3d4')['created']
        self.assertFalse(created['stream'])
        self.assertFalse(created['first_stream_in_environment'])

    def test_a_replay_keeps_the_answer_of_a_replay(self):
        first = self._upload(build_id='101', commit_hash='a1b2c3d4')
        self.assertTrue(first['created']['first_stream_in_environment'])
        replay = self._upload(build_id='101', commit_hash='a1b2c3d4')
        self.assertTrue(replay['idempotent_replay'])
        self.assertEqual(replay['created'], {'project': False, 'environment': False, 'stream': False,
                                             'first_stream_in_environment': False,
                                             'first_stream_of_scan_type': False})

    # -- preflight -------------------------------------------------------------------------------------------------

    def test_preflight_of_a_new_target_names_the_first_stream(self):
        self.assertEqual(self._would_create(), {'project': True, 'environment': True, 'stream': True,
                                                'first_stream_in_environment': True,
                                                'first_stream_of_scan_type': True})

    def test_preflight_of_a_discovered_environment_names_the_first_stream(self):
        self._discovered_environment()
        self.assertEqual(self._would_create(), {'project': False, 'environment': False, 'stream': True,
                                                'first_stream_in_environment': True,
                                                'first_stream_of_scan_type': True})

    def test_preflight_of_a_second_stream_is_not_first_and_an_existing_stream_creates_none(self):
        self._upload()
        self.assertEqual(self._would_create(test_title='Trivy Container Scan (arm64)'),
                         {'project': False, 'environment': False, 'stream': True,
                          'first_stream_in_environment': False,
                          'first_stream_of_scan_type': False})
        self.assertEqual(self._would_create(), {'project': False, 'environment': False, 'stream': False,
                                                'first_stream_in_environment': False,
                                                'first_stream_of_scan_type': False})

    # -- first_stream_of_scan_type -----------------------------------------------------------------------------------

    def test_a_new_scanner_in_an_environment_with_a_trivy_stream_is_the_first_of_its_scan_type(self):
        """A template adds a scanner: its first upload is a new stream in an existing Environment, and expected."""
        self._upload()
        created = self._semgrep()['created']
        self.assertEqual(created, {'project': False, 'environment': False, 'stream': True,
                                   'first_stream_in_environment': False, 'first_stream_of_scan_type': True})

    def test_a_drifted_trivy_stream_is_not_the_first_of_its_scan_type(self):
        self._upload()
        created = self._upload(test_title='Trivy Container Scan (drifted)')['created']
        self.assertEqual(created, {'project': False, 'environment': False, 'stream': True,
                                   'first_stream_in_environment': False, 'first_stream_of_scan_type': False})

    def test_a_second_upload_of_the_new_scanner_to_its_stream_creates_nothing(self):
        self._upload()
        self._semgrep(build_id='1', commit_hash='a1b2c3d4')
        created = self._semgrep(build_id='2', commit_hash='b1b2c3d4')['created']
        self.assertFalse(created['stream'])
        self.assertFalse(created['first_stream_of_scan_type'])

    def test_preflight_names_a_new_scanner_and_not_a_drifted_stream(self):
        self._upload()
        new_scanner = self._would_create(scan_type='Semgrep', scan_scope=None, test_title='Semgrep Code Scan')
        self.assertEqual(new_scanner, {'project': False, 'environment': False, 'stream': True,
                                       'first_stream_in_environment': False, 'first_stream_of_scan_type': True})
        drifted = self._would_create(test_title='Trivy Container Scan (drifted)')
        self.assertEqual(drifted, {'project': False, 'environment': False, 'stream': True,
                                   'first_stream_in_environment': False, 'first_stream_of_scan_type': False})


if __name__ == '__main__':
    unittest.main()
