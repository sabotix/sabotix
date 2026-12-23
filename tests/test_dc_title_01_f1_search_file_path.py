"""DC-TITLE-01-F1: the finding searches also match `file_path`.

Since DC-TITLE-01 a Dependency-Check title names the component, not the scanned file, so a search for
`swagger-ui-5.10.3.jar` found nothing. The two searches in FindingsService and the `/api/v2/findings/` search look at
`file_path` too. A person (or token) without access to the project still sees nothing: the access filter is untouched.
"""
import os
import unittest

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

JAR = 'swagger-ui-5.10.3.jar'
JAR_PATH = f'/app/lib/{JAR}/META-INF/resources/webjars/swagger-ui/5.10.3/dompurify.js'
SAST_PATH = 'src/main/java/com/acme/PaymentController.java'


class SearchFilePathTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'].clear()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        from models.native import NativeProduct
        self.portfolio = NativeProduct(name='contoso')
        db.session.add(self.portfolio)
        db.session.flush()
        self.project, self.dc, self.sast, self.plain = self._project('contoso-engine')
        self.other_project, self.other_dc, self.other_sast, _ = self._project('contoso-gateway')
        db.session.commit()

    def tearDown(self):
        self.app.config['CACHE'].clear()
        self.db.session.remove()
        self.ctx.pop()

    def _project(self, name):
        """A project with a Dependency-Check finding (component title, file in `file_path`), a SAST finding and one
        that matches neither search term."""
        from models.native import NativeEngagement, NativeEnvironment, NativeFinding, NativeProject, NativeTest
        db = self.db
        project = NativeProject(name=name, prod_type_id=self.portfolio.id)
        db.session.add(project)
        db.session.flush()
        engagement = NativeEngagement(name=f'{name}-eng', product_id=project.id)
        db.session.add(engagement)
        db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=project.id, project_id=engagement.id)
        db.session.add(env)
        db.session.flush()
        test = NativeTest(environment_id=env.id, title=f'{name} scan')
        db.session.add(test)
        db.session.flush()
        made = []
        for title, path, component in (
                ('DOMPurify 3.1.4 - CVE-2024-45801', JAR_PATH, 'DOMPurify'),
                ('Unvalidated amount', SAST_PATH, None),
                ('Unrelated finding', 'docs/readme.md', None)):
            finding = NativeFinding(test_id=test.id, title=title, file_path=path, component_name=component,
                                    severity='High', active=True, false_p=False, duplicate=False,
                                    out_of_scope=False, risk_accepted=False)
            db.session.add(finding)
            made.append(finding)
        db.session.flush()
        return (project, *made)

    # -- FindingsService ----------------------------------------------------------------------------------------

    def _all(self, term, product_ids=None):
        from services.findings_service import FindingsService
        return {r['id'] for r in FindingsService(self.db.session).get_all_findings(
            active_only=False, status='all', limit=100, with_source=False, search_query=term,
            product_ids=product_ids)}

    def _for_project(self, project, term):
        from services.findings_service import FindingsService
        rows = FindingsService(self.db.session).get_findings_for_product(
            project.id, search_query=term, limit=100, deduplicate=False)
        return {r['id'] for r in rows}

    def test_all_findings_search_finds_a_dependency_check_finding_by_its_file_name(self):
        self.assertEqual(self._all(JAR), {self.dc.id, self.other_dc.id})

    def test_all_findings_search_finds_a_sast_finding_by_its_file_name(self):
        found = self._all('PaymentController.java')
        self.assertEqual(found, {self.sast.id, self.other_sast.id})
        self.assertNotIn(self.plain.id, found)

    def test_all_findings_search_is_case_insensitive_and_matches_a_path_part(self):
        self.assertIn(self.dc.id, self._all('SWAGGER-UI-5.10.3.JAR'))
        self.assertIn(self.sast.id, self._all('com/acme/payment'))

    def test_component_name_search_still_works(self):
        self.assertEqual(self._all('DOMPurify'), {self.dc.id, self.other_dc.id})

    def test_all_findings_search_keeps_the_project_access_filter(self):
        self.assertEqual(self._all(JAR, product_ids=[self.project.id]), {self.dc.id})
        self.assertEqual(self._all(JAR, product_ids=[self.other_project.id]), {self.other_dc.id})
        self.assertEqual(self._all(JAR, product_ids=[]), set())          # a person with no project sees nothing

    def test_project_findings_search_finds_both_findings_by_file_name(self):
        self.assertEqual(self._for_project(self.project, JAR), {self.dc.id})
        self.assertEqual(self._for_project(self.project, 'PaymentController.java'), {self.sast.id})
        self.assertEqual(self._for_project(self.project, 'no-such-file.jar'), set())

    # -- /api/v2/findings/ --------------------------------------------------------------------------------------

    def _token(self, **scope):
        from services.api_token_service import generate_api_token
        import uuid
        _, raw = generate_api_token(f'f1-{uuid.uuid4().hex[:8]}', scopes='read', **scope)
        return raw

    def _v2_ids(self, raw, term):
        from flask import g
        for key in ('api_token', 'api_client', '_login_user'):
            g.pop(key, None)
        response = self.app.test_client().get(f'/api/v2/findings/?search={term}',
                                              headers={'Authorization': f'Token {raw}'})
        self.assertEqual(response.status_code, 200, response.get_data())
        body = response.get_json()
        self.assertEqual(body['count'], len(body['results']))
        return {r['id'] for r in body['results']}

    def test_v2_search_finds_findings_by_file_name(self):
        raw = self._token(project_ids=[self.project.id])
        self.assertEqual(self._v2_ids(raw, JAR), {self.dc.id})
        self.assertEqual(self._v2_ids(raw, 'PaymentController.java'), {self.sast.id})

    def test_v2_search_by_file_name_keeps_the_token_scope(self):
        raw = self._token(project_ids=[self.other_project.id])
        self.assertEqual(self._v2_ids(raw, JAR), {self.other_dc.id})
        self.assertEqual(self._v2_ids(raw, 'PaymentController.java'), {self.other_sast.id})


if __name__ == '__main__':
    unittest.main()
