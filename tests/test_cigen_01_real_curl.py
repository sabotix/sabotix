"""CIGEN-01: a generated upload script, run with the real curl against the real v3 API.

The app is served on 127.0.0.1 from a thread; the script is the generator's `shell` upload for Trivy and Gitleaks,
run by bash with the machine's own curl and jq. What the other tests check with a fake curl, this checks end to
end: the fields arrive as sent (a Project name with `@`, `;type=` and quotes included), the preflight stops a new
stream until SECOPS_NEW_STREAM=true, and a retry with SECOPS_BUILD_ID and SECOPS_COMMIT is an idempotent replay.
"""
import json
import os
import shutil
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support
from tests.cigen_support import HAS_CURL, HAS_JQ, Sandbox

FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'parsers'
PROJECT = "cigen @x;type=text/html 'quoted' $(id)"


@unittest.skipUnless(HAS_CURL and HAS_JQ, 'needs curl and jq')
class RealCurlTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from werkzeug.serving import make_server
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        patchers = [patch('services.notification_service.NotificationService.schedule_scan_notification'),
                    patch('services.ai_review_service.trigger_batch_ai_review')]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)
        from models import db
        from models.native import NativeProduct
        from services.api_token_service import generate_api_token
        with self.app.app_context():
            db.session.add(NativeProduct(name='contoso'))
            db.session.commit()
            _token, self.token = generate_api_token('cigen import', scopes='import', all_projects=True)
            db.session.remove()
        self.server = make_server('127.0.0.1', 0, self.app, threaded=True)
        self.url = f'http://127.0.0.1:{self.server.server_port}'
        self.thread = threading.Thread(target=self.server.serve_forever, name='cigen-test-server', daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)
        self.box = Sandbox()
        self.addCleanup(self.box.cleanup)

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(10)

    def _script(self, scanner, report_fixture, **ident):
        from services import ci_recipes
        from services.ci_generator import Identity, generate
        recipe = ci_recipes.RECIPES[scanner]
        shutil.copy(FIXTURES / scanner / report_fixture, os.path.join(self.box.work, recipe.report))
        identity = Identity(**{'product_name': 'contoso', 'project_name': PROJECT, 'environment': 'Tag Release',
                               'test_title': f'{scanner} CI', 'service': 'web', **ident})
        return generate(recipe, identity=identity, dashboard_url=self.url, site_name='Test', overrides={}).text

    def _run(self, script, **env):
        # The real curl and jq: no fakes on PATH.
        result = self.box.run(script, {'SECOPS_API_TOKEN': self.token, **env}, fake_path=False)
        return result

    def _findings(self):
        from models import db
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
        with self.app.app_context():
            rows = (db.session.query(NativeProject.name, NativeTest.title, NativeFinding.id)
                    .join(NativeEnvironment, NativeEnvironment.product_id == NativeProject.id)
                    .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
                    .join(NativeFinding, NativeFinding.test_id == NativeTest.id).all())
            db.session.remove()
        return rows

    def test_trivy_upload_gate_and_replay(self):
        script = self._script('Trivy Scan', 'findings.json')

        stopped = self._run(script)
        self.assertEqual(stopped.returncode, 1, stopped.stderr)
        self.assertIn('would start a new stream', stopped.stderr)
        self.assertEqual(self._findings(), [], 'nothing was uploaded')

        first = self._run(script, SECOPS_NEW_STREAM='true', SECOPS_BUILD_ID='41', SECOPS_COMMIT='abcdef1')
        self.assertEqual(first.returncode, 0, first.stderr)
        body = json.loads(first.stdout)
        self.assertEqual(body['scanner'], 'Trivy Scan')
        self.assertTrue(body['created']['stream'])
        self.assertFalse(body['idempotent_replay'])
        rows = self._findings()
        self.assertTrue(rows)
        self.assertEqual({name for name, _title, _id in rows}, {PROJECT}, 'the name arrived byte for byte')

        replay = self._run(script, SECOPS_BUILD_ID='41', SECOPS_COMMIT='abcdef1')
        self.assertEqual(replay.returncode, 0, replay.stderr)
        self.assertTrue(json.loads(replay.stdout)['idempotent_replay'])
        self.assertEqual(len(self._findings()), len(rows))

    def test_gitleaks_upload_and_a_refusal(self):
        script = self._script('Gitleaks Scan', 'findings.json')
        result = self._run(script, SECOPS_NEW_STREAM='true')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['scanner'], 'Gitleaks Scan')
        self.assertEqual(len(self._findings()), 2)

        refused = self._run(self._script('Gitleaks Scan', 'findings.json', product_name='no-such-product'),
                            SECOPS_NEW_STREAM='true')
        self.assertEqual(refused.returncode, 1)
        self.assertIn('does not exist', refused.stderr)

        wrong_token = self._run(script, SECOPS_NEW_STREAM='true', SECOPS_API_TOKEN='sec_live_wrong')
        self.assertEqual(wrong_token.returncode, 1)
        self.assertIn('credentials', wrong_token.stderr)


if __name__ == '__main__':
    unittest.main()
