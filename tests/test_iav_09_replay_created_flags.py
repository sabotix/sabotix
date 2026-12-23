"""IAV-09 — an idempotent replay reports that it created nothing.

`docs/import-api-v3.md`: "`idempotent_replay` | The same commit, build, file and
options were uploaded before; the earlier result is returned and nothing
changed." `created` answers what THIS call created, and a replay created
nothing, so every flag is false.

Before the fix, the replay of a stream's first upload answered
`created.stream=true` next to `project`/`environment=false`: the project and
environment flags were resolved at replay time (they exist now), the stream flag
looked for another test in the stream and found none. A CI job that retried
its upload (the IAV-08 template) read that as a drifted stream field and ended
orange.
"""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

TOKEN = 'iav09-test-token'
URL = '/api/v3/import-scan/'
NOTHING = {'project': False, 'environment': False, 'stream': False, 'first_stream_in_environment': False,
           'first_stream_of_scan_type': False}

TRIVY_ONE = json.dumps({
    'SchemaVersion': 2, 'ArtifactName': 'app:1.0', 'ArtifactType': 'container_image',
    'Results': [{'Target': 'app', 'Class': 'lang-pkgs', 'Vulnerabilities': [{
        'VulnerabilityID': 'CVE-2021-9999', 'PkgName': 'lodash', 'InstalledVersion': '1.0.0',
        'Severity': 'HIGH', 'Description': 'Test finding'}]}],
}).encode()


class ReplayCreatedFlagsTest(unittest.TestCase):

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

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    def _upload(self, build_id, commit_hash):
        data = {
            'product_name': 'contoso', 'project_name': 'contoso-anomaly-engine', 'environment': 'Tag Release',
            'scan_type': 'Trivy Scan', 'test_title': 'Trivy Container Scan', 'service': 'anomaly-engine',
            'close_old_findings': 'true', 'scan_scope': 'vuln,secret',
            'build_id': build_id, 'commit_hash': commit_hash,
            'file': (io.BytesIO(TRIVY_ONE), 'trivy.json'),
        }
        resp = self.client.post(URL, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {TOKEN}'})
        self.assertEqual(resp.status_code, 201, resp.get_json())
        return resp.get_json()

    def test_replay_of_a_streams_first_upload_reports_nothing_created(self):
        first = self._upload('101', 'a1b2c3d4')
        self.assertEqual(first['created'], {'project': True, 'environment': True, 'stream': True,
                                          'first_stream_in_environment': True,
                                          'first_stream_of_scan_type': True})
        self.assertFalse(first['idempotent_replay'])

        replay = self._upload('101', 'a1b2c3d4')
        self.assertTrue(replay['idempotent_replay'])
        self.assertEqual(replay['import_id'], first['import_id'], 'the earlier import is returned')
        self.assertEqual(replay['created'], NOTHING)

    def test_replay_after_a_later_run_reports_nothing_created(self):
        first = self._upload('101', 'a1b2c3d4')
        self._upload('102', 'b1b2c3d4')
        replay = self._upload('101', 'a1b2c3d4')
        self.assertTrue(replay['idempotent_replay'])
        self.assertEqual(replay['import_id'], first['import_id'])
        self.assertEqual(replay['created'], NOTHING)

    def test_a_replay_never_reports_a_new_stream(self):
        """Whatever the stream's history: the rule the CI template relies on."""
        for build, commit in (('201', 'c1c2c3c4'), ('202', 'd1d2d3d4')):
            self._upload(build, commit)
            for _ in range(2):
                replay = self._upload(build, commit)
                self.assertTrue(replay['idempotent_replay'])
                self.assertFalse(replay['created']['stream'])


if __name__ == '__main__':
    unittest.main()
