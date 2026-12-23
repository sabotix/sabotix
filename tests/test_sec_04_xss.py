"""SEC-04 (XSS): stored URLs in links, an unescaped product name, and a |safe flash list.

Semgrep's XSS findings that were real:

1. A repository address reached `href` attributes with no scheme check. It
   arrives through the import API (`source_code_management_uri`, v3
   `repository_url`) and the environment form, which project maintainers can
   use. A `javascript:` value there runs in this application's origin when an
   admin clicks "repository". The import now stores only http(s) addresses and
   reports anything else as a warning; the templates render stored URLs through
   `safe_href`, which also covers the tracker/GitLab URLs.
2. The product-created flash put the product name into Markup unescaped.
3. The API token page rendered every flash with |safe.
"""
import io
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

TOKEN = 'sec04-xss-token'
EVIL = 'javascript:alert(document.domain)'
TRIVY_ONE = json.dumps({
    'SchemaVersion': 2, 'ArtifactName': 'app:1.0', 'ArtifactType': 'container_image',
    'Results': [{'Target': 'app', 'Class': 'lang-pkgs', 'Vulnerabilities': [{
        'VulnerabilityID': 'CVE-2021-9999', 'PkgName': 'lodash', 'InstalledVersion': '1.0.0',
        'Severity': 'HIGH', 'Description': 'Test finding'}]}],
}).encode()


class SafeHrefTest(unittest.TestCase):

    def test_values(self):
        from utils.safe_links import safe_href
        for value in (EVIL, 'JavaScript:alert(1)', ' javascript:alert(1)', 'java\tscript:alert(1)',
                      'data:text/html,<script>alert(1)</script>', 'vbscript:msgbox(1)',
                      '//evil.example/x', '/\\evil.example', 'relative/path', '', None):
            with self.subTest(value=value):
                self.assertEqual(safe_href(value), '#')
        for value in ('https://gitlab.example/group/repo', 'http://gitlab.example/x', 'mailto:a@example.com',
                      '/findings/1', '#top'):
            with self.subTest(value=value):
                self.assertEqual(safe_href(value), value)

    def test_repository_url(self):
        from utils.safe_links import http_repository_url
        self.assertEqual(http_repository_url('https://gitlab.example/g/r'), ('https://gitlab.example/g/r', None))
        self.assertEqual(http_repository_url(''), (None, None))
        self.assertEqual(http_repository_url(None), (None, None))
        for value in (EVIL, 'git@gitlab.example:g/r.git', 'ftp://x/y', 'https:///nohost'):
            with self.subTest(value=value):
                url, warning = http_repository_url(value, field='repository_url')
                self.assertIsNone(url)
                self.assertEqual(warning, 'repository_url ignored: only http(s) is accepted')


class _AppCase(unittest.TestCase):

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
        from models import User, db
        from models.native import NativeProduct
        self.db = db
        admin = User(id='admin_sec04x', name='Admin SEC04X', email='admin_sec04x@test.com')
        admin.role = 'admin'
        portfolio = NativeProduct(name='contoso')
        db.session.add_all([admin, portfolio])
        db.session.commit()
        self.portfolio_id = portfolio.id

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    def _login(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_sec04x'
            sess['_fresh'] = True

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return sess.get('_flashes', [])

    def _environment(self, env_id):
        from models.native import NativeEnvironment
        self.db.session.expire_all()
        return self.db.session.get(NativeEnvironment, env_id)


class ImportRepositoryUrlTest(_AppCase):

    def _post(self, url, data):
        return self.client.post(url, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {TOKEN}'})

    def test_v2_import_drops_a_script_url_and_says_so(self):
        res = self._post('/api/v2/import-scan/', {
            'product_type_name': 'contoso', 'product_name': 'contoso-anomaly-engine',
            'engagement_name': 'Tag Release', 'scan_type': 'Trivy Scan', 'test_title': 'Trivy',
            'service': 'svc', 'source_code_management_uri': EVIL,
            'file': (io.BytesIO(TRIVY_ONE), 'trivy.json')})
        self.assertEqual(res.status_code, 201, res.get_json())
        body = res.get_json()
        self.assertIsNone(self._environment(body['environment_id']).source_code_management_uri)
        self.assertIn('source_code_management_uri ignored: only http(s) is accepted', body['warnings'])

    def test_v2_import_keeps_an_https_url(self):
        res = self._post('/api/v2/import-scan/', {
            'product_type_name': 'contoso', 'product_name': 'contoso-anomaly-engine',
            'engagement_name': 'Tag Release', 'scan_type': 'Trivy Scan', 'test_title': 'Trivy',
            'service': 'svc', 'source_code_management_uri': 'https://gitlab.example/g/r',
            'file': (io.BytesIO(TRIVY_ONE), 'trivy.json')})
        self.assertEqual(res.status_code, 201, res.get_json())
        self.assertEqual(self._environment(res.get_json()['environment_id']).source_code_management_uri,
                         'https://gitlab.example/g/r')

    def test_v3_import_drops_a_script_url_and_says_so(self):
        res = self._post('/api/v3/import-scan/', {
            'product_name': 'contoso', 'project_name': 'contoso-anomaly-engine', 'environment': 'Tag Release',
            'scan_type': 'Trivy Scan', 'test_title': 'Trivy', 'service': 'svc', 'close_old_findings': 'true',
            'scan_scope': 'vuln,secret', 'repository_url': EVIL,
            'file': (io.BytesIO(TRIVY_ONE), 'trivy.json')})
        self.assertEqual(res.status_code, 201, res.get_json())
        body = res.get_json()
        self.assertIsNone(self._environment(body['environment_id']).source_code_management_uri)
        self.assertIn('repository_url ignored: only http(s) is accepted', body['warnings'])


class RenderedLinksTest(_AppCase):

    def _project_with_stored_url(self, url):
        from models.native import NativeEnvironment, NativeProject
        project = NativeProject(name='contoso-render', prod_type_id=self.portfolio_id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=project.id, source_code_management_uri=url)
        self.db.session.add(env)
        self.db.session.commit()
        return project, env

    def test_a_stored_script_url_renders_as_a_dead_link(self):
        # A row written before this fix (or by any other writer) must not become a live link.
        # The address may still appear as escaped text (link text, the edit form's value); what
        # must not exist is an href that starts with it.
        project, _env = self._project_with_stored_url(EVIL)
        self._login()
        for path in (f'/project/{project.id}', f'/config/products/{project.id}/environments'):
            with self.subTest(page=path):
                html = self.client.get(path).get_data(as_text=True)
                self.assertIsNone(re.search(r'href="\s*javascript:', html, re.I))

    def test_an_https_url_still_renders(self):
        project, _env = self._project_with_stored_url('https://gitlab.example/g/r')
        self._login()
        html = self.client.get(f'/config/products/{project.id}/environments').get_data(as_text=True)
        self.assertIn('href="https://gitlab.example/g/r"', html)

    def test_environment_form_does_not_store_a_script_url(self):
        project, env = self._project_with_stored_url('https://gitlab.example/g/r')
        self._login()
        self.client.post(f'/config/products/{project.id}/environments', data={
            'action': 'edit', 'id': env.id, 'name': 'Tag Release', 'source_code_management_uri': EVIL})
        # ENV-EDIT-ADDRESS-KEEP: the unstorable text is dropped, the stored address stays.
        self.assertEqual(self._environment(env.id).source_code_management_uri, 'https://gitlab.example/g/r')
        self.assertTrue(any('Repository URL was not saved' in m for _c, m in self._flashes()))


class FlashEscapingTest(_AppCase):

    def test_product_name_is_escaped_in_the_created_flash(self):
        self._login()
        self.client.post('/config/products', data={'action': 'create', 'name': '<img src=x onerror=alert(1)>',
                                                   'prod_type_id': str(self.portfolio_id)})
        flashed = ' '.join(str(m) for _c, m in self._flashes())
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', flashed)
        self.assertNotIn('<img src=x', flashed)

    def test_api_token_page_escapes_plain_flashes_and_keeps_markup_ones(self):
        from markupsafe import Markup
        self._login()
        with self.client.session_transaction() as sess:
            sess['_flashes'] = [('warning', '<b>plain-sec04</b>'), ('success', Markup('<strong>markup-sec04</strong>'))]
        html = self.client.get('/config/api-tokens').get_data(as_text=True)
        self.assertIn('&lt;b&gt;plain-sec04&lt;/b&gt;', html)
        self.assertNotIn('<b>plain-sec04</b>', html)       # base.html escapes; the page's own list must too
        self.assertIn('<strong>markup-sec04</strong>', html)


if __name__ == '__main__':
    unittest.main()
