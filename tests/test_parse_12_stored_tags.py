"""PARSE-12 follow-ups 2: a finding stored with the tags an older parser wrote, and what a reimport makes of them.

An import adds the tags of the report to the ones a matched finding has and removes none. So a stored CycloneDX OS
package (`['cyclonedx', 'sca']`: the parser tagged every component `sca` until it read the PURL) and a stored Trivy OS
package from a report with no `Class` (`['trivy', 'sca']`) carry both tags once their report is imported again. The
source classifier, the AI review and No-Fix Auto-RA read `os-package` first, so such a finding is an OS package there;
the OWASP dependency filter keeps the rule approved in OWASP-07, both tags counted once, as a library.

The parsers' side is in `test_cyclonedx_parser.py` and `test_parsers.py`, the classifier's in
`test_finding_classification.py` and `test_parse_12_trivy_k8s.py`; this file is the same rules through a real import
and reimport (API v2) on PostgreSQL.
"""
import io
import os
import sys
import unittest
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault('API_KEY', 'test-secret-token')
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import parser_fixtures as fx, pg_support  # noqa: E402

TOKEN = 'test-secret-token'


class StoredTagsAfterAReimportTest(unittest.TestCase):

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

    def _send(self, endpoint, folder, name, build_id):
        data = {
            'product_name': 'TestProduct', 'engagement_name': 'stored-tags', 'environment': 'main',
            'scan_type': folder, 'test_title': 'stored tags', 'service': 'stored-tags', 'build_id': str(build_id),
            'file': (io.BytesIO(fx.read_fixture(folder, name)), name),
        }
        resp = self.client.post(f'/api/v2/{endpoint}-scan/', data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {TOKEN}'})
        self.assertEqual(resp.status_code, 201, resp.get_json())
        return resp.get_json()['statistics']

    def _findings(self):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.query(NativeFinding).all()

    def _store_tags(self, tags):
        """Put on every finding the tags the parser wrote before it knew `os-package`."""
        for finding in self._findings():
            finding.tags = list(tags)
        self.db.session.commit()

    def _tag_shapes(self):
        return Counter(tuple(finding.tags) for finding in self._findings())

    def _classes(self):
        """{class: findings} as the dashboard shows them when nobody has classified a finding."""
        from services.findings_service import FindingsService
        service = FindingsService(self.db.session)
        return dict(Counter(service._determine_auto_classification(finding) for finding in self._findings()))

    def _ai_review_sees_os(self):
        from services.ai_review_service import is_os_source_type
        return dict(Counter(is_os_source_type(finding, session=self.db.session) for finding in self._findings()))

    def _dependency_rows(self):
        """(library, os_package): the OWASP dependency view's two rows, as that filter counts them."""
        from models.native import NativeFinding
        from services.findings_service import FindingsService
        rows = [self.db.session.query(NativeFinding).filter(FindingsService._dependency_finding_filter(kind)).count()
                for kind in ('library', 'os_package')]
        return tuple(rows)

    def test_a_stored_cyclonedx_os_package_is_an_os_package_once_its_report_is_imported_again(self):
        """DefectDojo's Ubuntu SBOM: 14 findings whose components are deb packages."""
        folder, name = 'CycloneDX SBOM', 'real-defectdojo-issue-9277.json'
        self.assertEqual(self._send('import', folder, name, 1)['new'], 14)
        self.assertEqual(self._tag_shapes(), {('cyclonedx', 'os-package'): 14})
        self.assertEqual(self._classes(), {'os': 14})

        # What the database holds for such a finding today: what the parser wrote before it read the PURL. (PURLs are
        # not stored, so until its report is imported again nothing tells such a finding from a library.)
        self._store_tags(['cyclonedx', 'sca'])
        self.assertEqual(self._send('reimport', folder, name, 2)['untouched'], 14)

        self.assertEqual(self._tag_shapes(), {('cyclonedx', 'sca', 'os-package'): 14})
        self.assertEqual(self._classes(), {'os': 14})
        self.assertEqual(self._ai_review_sees_os(), {True: 14})
        # The dependency view keeps its approved rule: both tags, counted once, as a library.
        self.assertEqual(self._dependency_rows(), (14, 0))

    def test_a_stored_trivy_os_package_is_an_os_package_before_and_after_its_report_is_imported_again(self):
        """DefectDojo's pre-0.20 Trivy output (no `Class`): 93 Debian packages."""
        folder, name = 'Trivy Scan', 'real-defectdojo-legacy-many-vulns.json'
        self.assertEqual(self._send('import', folder, name, 1)['new'], 93)
        self.assertEqual(self._tag_shapes(), {('trivy', 'os-package'): 93})

        # Stored as the parser wrote it then: `sca` on an OS target, which the target rule keeps an OS package.
        self._store_tags(['trivy', 'sca'])
        self.assertEqual(self._classes(), {'os': 93})

        self.assertEqual(self._send('reimport', folder, name, 2)['untouched'], 93)
        self.assertEqual(self._tag_shapes(), {('trivy', 'sca', 'os-package'): 93})
        self.assertEqual(self._classes(), {'os': 93})
        self.assertEqual(self._ai_review_sees_os(), {True: 93})
        self.assertEqual(self._dependency_rows(), (93, 0))


if __name__ == '__main__':
    unittest.main()
