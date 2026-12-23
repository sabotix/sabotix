"""CIGEN-01: the OpenAPI document, its route, the API document and its help page.

The spec is built from the code (`services/api_v3_contract.py`), so these tests pin it to the lists the import
enforces, and pin `docs/import-api-v3.md`'s tables to the same lists. `GET /api/v3/openapi.json` needs a session or
any valid token (organizer D7); `/help/api/v3` needs a session.
"""
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import api_v3_contract as contract
from services import scanner_catalog_service as catalog
from services.import_v3_service import KNOWN_FIELDS, REQUIRED_FIELDS, UPLOAD_FIELDS

DOC = Path(__file__).resolve().parent.parent / 'docs' / 'import-api-v3.md'
STATUSES = {'400', '401', '403', '409', '422', '429', '500'}


def _section(text, heading):
    """The lines under a Markdown heading, up to the next heading of any level."""
    lines = text.splitlines()
    out = []
    for line in lines[lines.index(heading) + 1:]:
        if line.startswith('#'):
            break
        out.append(line)
    return out


def _table_rows(lines):
    rows = [line for line in lines if line.startswith('|')]
    return [[cell.strip() for cell in row.strip('|').split('|')] for row in rows[2:]]


class ContractTest(unittest.TestCase):

    def setUp(self):
        self.doc = contract.openapi(server_url='https://secops.example.com/', version='0.7.8')

    def _schema(self, path):
        return self.doc['paths'][path]['post']['requestBody']['content']['multipart/form-data']['schema']

    def test_fields_are_the_ones_the_import_enforces(self):
        self.assertEqual(set(contract.FIELDS), set(KNOWN_FIELDS))
        upload = self._schema(contract.IMPORT_PATH)
        # DAST-03: `visited_urls` is a second, optional upload.
        self.assertEqual(set(upload['properties']), set(KNOWN_FIELDS) | set(UPLOAD_FIELDS))
        self.assertEqual(upload['required'], list(REQUIRED_FIELDS) + ['file'])
        self.assertFalse(upload['additionalProperties'])
        preflight = self._schema(contract.PREFLIGHT_PATH)
        # DAST-01: the preflight takes the report optionally, to count DAST routing.
        self.assertEqual(set(preflight['properties']), set(KNOWN_FIELDS) | set(UPLOAD_FIELDS))
        self.assertEqual(preflight['required'], list(REQUIRED_FIELDS))

    def test_scan_type_lists_every_builtin_spelling(self):
        expected = []
        for name, _key, _cat, aliases, _drivers in catalog.DEFAULT_SCANNERS:
            expected += [name, *aliases]
        schema = self._schema(contract.IMPORT_PATH)['properties']['scan_type']
        self.assertEqual(schema['anyOf'][0]['enum'], expected + ['SARIF'])

    def test_every_endpoint_documents_every_status(self):
        for path, success in ((contract.IMPORT_PATH, '201'), (contract.PREFLIGHT_PATH, '200')):
            with self.subTest(path):
                self.assertEqual(set(self.doc['paths'][path]['post']['responses']), STATUSES | {success})

    def test_no_v2_in_the_spec(self):
        import json
        self.assertNotIn('/api/v2', json.dumps(self.doc))
        self.assertNotIn('engagement', json.dumps(self.doc))

    def test_valid_openapi_3_1(self):
        from openapi_spec_validator import validate   # dev dependency (pyproject, CIGEN-01 D2)
        validate(self.doc)
        self.assertEqual(self.doc['servers'], [{'url': 'https://secops.example.com'}])


class DocumentDriftTest(unittest.TestCase):
    """docs/import-api-v3.md is written by hand; its tables must not drift from the code."""

    def setUp(self):
        self.text = DOC.read_text()

    def test_field_table_is_known_fields(self):
        rows = _table_rows(_section(self.text, '## Fields'))
        names = set()
        for row in rows:
            names.update(re.findall(r'`([a-z_]+)`', row[0]))
        self.assertEqual(names, set(KNOWN_FIELDS) | set(UPLOAD_FIELDS))

    def test_scanner_table_is_the_catalog(self):
        rows = _table_rows(_section(self.text, '### Scanners (`scan_type`)'))
        documented = {re.findall(r'`([^`]+)`', row[0])[0]: re.findall(r'`([^`]+)`', row[1]) for row in rows}
        self.assertEqual(documented, {name: list(aliases) for name, _k, _c, aliases, _d in catalog.DEFAULT_SCANNERS})

    def test_status_table_covers_every_status(self):
        rows = _table_rows(_section(self.text, '### Errors'))
        self.assertEqual({row[0].strip('`') for row in rows}, STATUSES)

    def test_the_count_for_a_scoped_token_is_in_the_contract_and_the_document(self):
        # TOK-01 K7: a token scoped to projects reads how many Projects are outside its scope, never which.
        schemas = contract.openapi()['components']['schemas']
        for name in ('ImportRouting', 'PreflightRouting'):
            with self.subTest(name):
                routing = next(branch for branch in schemas[name]['oneOf']
                               if branch['properties'].get('applied') == {'const': True})
                self.assertEqual(routing['properties']['outside_token_scope']['type'], 'integer')
                self.assertNotIn('outside_token_scope', routing['required'])       # absent for an all-projects token
        self.assertIn('`outside_token_scope`', self.text)

    def test_fixed_limitations_are_gone(self):
        # PARSE-07 (0.7.8) reads embedded archives; a later fix removes its own row the same way.
        self.assertNotIn('embedded archives', self.text)
        # PARSE-13: Snyk Code has its own scanner; the row that sent it to a hand-registered SARIF driver is gone.
        self.assertNotIn('Snyk Code output (SARIF) under', self.text)

    def test_examples_send_text_fields_with_form_string(self):
        code = '\n'.join(re.findall(r'```(?:sh|yaml)\n(.*?)```', self.text, re.S))
        self.assertIn('--form-string', code)
        # Only the uploads go with -F: the report and (DAST-03) the visited-URL list.
        self.assertEqual(re.findall(r'-F (?![\'"]?(?:file|visited_urls)=@)\S+', code), [])
        self.assertIn('/api/v3/openapi.json', self.text)
        # NAV-01 part 3: the API tokens page is Integrations › API tokens; the contract's description says the same.
        self.assertIn('Integrations › API tokens', self.text)
        self.assertIn('Integrations › API tokens', contract.openapi()['info']['description'])


class RoutesTest(unittest.TestCase):

    def setUp(self):
        from tests import pg_support
        pg_support.reset_schema()
        self._api_key = os.environ.pop('API_KEY', None)
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        from models import db
        from models.dashboard import User
        from services.api_token_service import generate_api_token
        with self.app.app_context():
            user = User(id='cg-dev', name='Dev', email='cg-dev@example.com')
            user.role = 'user'
            db.session.add(user)
            db.session.commit()
            _token, self.read_token = generate_api_token('cigen read', scopes='read', all_projects=True)
            db.session.remove()

    def tearDown(self):
        if self._api_key is not None:
            os.environ['API_KEY'] = self._api_key

    def _login(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'cg-dev'
            sess['_fresh'] = True

    def test_openapi_needs_a_session_or_any_valid_token(self):
        anonymous = self.client.get('/api/v3/openapi.json')
        self.assertEqual(anonymous.status_code, 401)
        self.assertEqual(self.client.get('/api/v3/openapi.json',
                                         headers={'Authorization': 'Token sec_live_wrong'}).status_code, 401)
        with_token = self.client.get('/api/v3/openapi.json', headers={'Authorization': f'Token {self.read_token}'})
        self.assertEqual(with_token.status_code, 200, with_token.get_data(as_text=True))
        self.assertEqual(with_token.get_json()['openapi'], '3.1.0')
        self.assertEqual(self.client.get('/api/v3/openapi.json', headers={'X-API-Key': self.read_token}).status_code,
                         200)
        self._login()
        with_session = self.client.get('/api/v3/openapi.json')
        self.assertEqual(with_session.status_code, 200)
        self.assertIn(contract.IMPORT_PATH, with_session.get_json()['paths'])
        self.assertIn('no-store', with_session.headers['Cache-Control'])

    def test_openapi_refusals_are_not_counted_as_upload_rejections(self):
        self.client.get('/api/v3/openapi.json')
        from models import db
        from models.dashboard import UploadRejection
        with self.app.app_context():
            self.assertEqual(db.session.query(UploadRejection).count(), 0)
            db.session.remove()

    def test_help_page_needs_a_login_and_renders_the_document(self):
        anonymous = self.client.get('/help/api/v3')
        self.assertEqual(anonymous.status_code, 302)
        self.assertIn('/auth/login', anonymous.headers['Location'])
        self._login()
        page = self.client.get('/help/api/v3')
        self.assertEqual(page.status_code, 200)
        html = page.get_data(as_text=True)
        self.assertIn('<h1', html)
        self.assertIn('<table>', html)
        self.assertIn('--form-string', html)
        self.assertIn('href="/api/v3/openapi.json"', html)
        self.assertIn('href="/help/api/v3"', html, 'the sidebar links the page')
        self.assertNotIn('href="/config/api-tokens"', html.split('<main')[-1] if '<main' in html else html,
                         'the API tokens button is for admins only')

    def test_help_page_sanitizes_the_document(self):
        with tempfile.NamedTemporaryFile('w', suffix='.md', delete=False) as f:
            f.write('# Doc\n\n<script>alert(1)</script>\n\n<a href="javascript:alert(2)">x</a> '
                    '<img src=x onerror=alert(3)>\n')
        self.addCleanup(os.unlink, f.name)
        self._login()
        with patch('routes.help.API_V3_DOC', f.name):
            html = self.client.get('/help/api/v3').get_data(as_text=True)
        body = html.split('doc-content', 1)[1]
        self.assertNotIn('<script>alert(1)', body)
        self.assertNotIn('javascript:alert', body)
        self.assertNotIn('onerror', body)


if __name__ == '__main__':
    unittest.main()
