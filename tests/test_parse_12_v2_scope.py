"""PARSE-12 follow-up (open question 2): what a v2 upload of a `trivy k8s` report closes when it sends no `scan_scope`.

API v2 has no scope field in its contract, so the report itself says which classes it may close. An image report is
read as Trivy's default run (vulnerabilities and secrets). A cluster report is read that way only when it has image
results; a `--skip-images` or misconfig-only cluster run looked at no image, and must not close the vulnerabilities
an earlier full run found. v3 requires `scan_scope`, and a declared scope is read before any inference.

The parser side (which classes a report claims) is in `test_parse_12_trivy_k8s.py`; this file is the same rule through
the import: what stays open and what closes.
"""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault('API_KEY', 'test-secret-token')
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support  # noqa: E402
from tests.test_parse_12_trivy_k8s import (  # noqa: E402
    IMAGE_TARGET, _cluster, _config_result, _resource, _vulnerable_image,
)

TOKEN = 'test-secret-token'
NAMESPACE, KIND, NAME = 'payments', 'Deployment', 'api'

#: A clean image: Trivy lists its packages and finds nothing wrong with them.
CLEAN_IMAGE = {'Target': IMAGE_TARGET, 'Class': 'os-pkgs', 'Type': 'debian'}


def _workload(*results):
    return _resource(NAMESPACE, KIND, NAME, list(results))


def _manifest(*checks):
    return _config_result(KIND, NAME, *checks)


#: One vulnerability in the image and two checks the manifest fails.
FULL_RUN = _cluster(_workload(_vulnerable_image()), _workload(_manifest('KSV001', 'KSV012')))
#: The same cluster scanned without looking at its images (`--skip-images`): one of the two checks is fixed.
SKIP_IMAGES_RUN = _cluster(_workload(_manifest('KSV001')))
#: A full run after the image was rebuilt: its packages are listed, none is vulnerable, and one check is fixed.
FIXED_IMAGE_RUN = _cluster(_workload(CLEAN_IMAGE), _workload(_manifest('KSV001')))


class V2ClusterScopeInferenceTest(unittest.TestCase):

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
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    def _send(self, endpoint, report, build_id, **extra):
        """POST a cluster report to API v2 with no `scan_scope` unless `extra` has one."""
        data = {
            'product_name': 'TestProduct', 'engagement_name': 'platform-kind-parse12', 'environment': 'kind-parse12',
            'scan_type': 'Trivy Scan', 'test_title': 'Trivy Kubernetes Scan', 'service': 'kind-parse12',
            'build_id': str(build_id), 'file': (io.BytesIO(json.dumps(report).encode()), 'k8s.json'),
        }
        data.update(extra)
        resp = self.client.post(f'/api/v2/{endpoint}-scan/', data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {TOKEN}'})
        self.assertEqual(resp.status_code, 201, resp.get_json())
        return resp.get_json()

    def _open_checks_and_vulnerabilities(self):
        """{title of every open finding}: the robust-active set, as the dashboard counts it."""
        from models.native import NativeFinding
        from services.findings_service import FindingsService
        self.db.session.expire_all()
        rows = self.db.session.query(NativeFinding.title).filter(FindingsService._robust_active_filter()).all()
        return {title for (title,) in rows}

    VULNERABILITY = 'libexample1 - CVE-2024-11111'
    KSV001 = 'KSV001: Check KSV001'
    KSV012 = 'KSV012: Check KSV012'

    def test_a_run_that_skipped_the_images_closes_no_vulnerability(self):
        first = self._send('import', FULL_RUN, 1)
        self.assertEqual(first['statistics']['new'], 3, first)
        self.assertEqual(self._open_checks_and_vulnerabilities(), {self.VULNERABILITY, self.KSV001, self.KSV012})

        skipped = self._send('reimport', SKIP_IMAGES_RUN, 2)
        self.assertEqual(skipped['scan_status'], 'ok', skipped)
        # The misconfiguration it scanned and no longer finds is closed; the vulnerability it never looked for is not.
        self.assertEqual(skipped['statistics']['closed'], 1, skipped['statistics'])
        self.assertEqual(self._open_checks_and_vulnerabilities(), {self.VULNERABILITY, self.KSV001})

    def test_a_run_with_image_results_closes_the_vulnerability_that_is_gone(self):
        self._send('import', FULL_RUN, 1)
        fixed = self._send('reimport', FIXED_IMAGE_RUN, 2)
        self.assertEqual(fixed['scan_status'], 'ok', fixed)
        self.assertEqual(fixed['statistics']['closed'], 2, fixed['statistics'])
        self.assertEqual(self._open_checks_and_vulnerabilities(), {self.KSV001})

    def test_a_declared_scope_is_read_before_the_inference(self):
        """`scan_scope` says the run did scan vulnerabilities: a report without image results then closes them."""
        self._send('import', FULL_RUN, 1)
        declared = self._send('reimport', SKIP_IMAGES_RUN, 2, scan_scope='vuln,misconfig')
        self.assertEqual(declared['statistics']['closed'], 2, declared['statistics'])
        self.assertEqual(self._open_checks_and_vulnerabilities(), {self.KSV001})

    def test_a_declared_scope_without_vulnerabilities_keeps_them_even_with_image_results(self):
        self._send('import', FULL_RUN, 1)
        declared = self._send('reimport', FIXED_IMAGE_RUN, 2, scan_scope='misconfig')
        self.assertEqual(declared['statistics']['closed'], 1, declared['statistics'])
        self.assertEqual(self._open_checks_and_vulnerabilities(), {self.VULNERABILITY, self.KSV001})


if __name__ == '__main__':
    unittest.main()
