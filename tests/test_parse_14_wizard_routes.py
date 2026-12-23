"""PARSE-14 part 2: the parser builder wizard's routes.

Who may open it (admin and sec_admin; a developer is sent away), the AI card (admin only, K3 b; off with its reason,
K4 a), inspect (structure and first guess), the dry run (writes nothing, escapes what the report says, caps the
sample), the archive case (no definition can read it: the coded request is the way out), the request download (no
sample content) and the parsers page without inline JS.
"""
import io
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support  # noqa: E402
from tests.test_parse_14_schema_v2 import fixture, minimal_doc  # noqa: E402


class WizardRoutesTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.admin = User(id='pb-admin', name='A', email='a@pb.test'); self.admin.role = 'admin'
        self.sec = User(id='pb-sec', name='S', email='s@pb.test'); self.sec.role = 'sec_admin'
        self.dev = User(id='pb-dev', name='D', email='d@pb.test'); self.dev.role = 'developer'
        db.session.add_all([self.admin, self.sec, self.dev])
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True

    def _post(self, path, data, user=None):
        self._login(user or self.admin)
        return self.client.post(path, data=data, content_type='multipart/form-data')

    def _counts(self):
        from models.native import NativeFinding, NativeTest, NativeParserDefinition, NativeScanTool
        from models.dashboard import AuditLog
        return tuple(self.db.session.query(m).count()
                     for m in (NativeFinding, NativeTest, NativeParserDefinition, NativeScanTool, AuditLog))

    # -- who sees what -------------------------------------------------------------------------------------------

    def test_admin_and_sec_admin_open_the_builder_a_developer_does_not(self):
        self._login(self.admin)
        self.assertEqual(self.client.get('/config/parsers/builder').status_code, 200)
        self._login(self.sec)
        self.assertEqual(self.client.get('/config/parsers/builder').status_code, 200)
        self._login(self.dev)
        self.assertNotEqual(self.client.get('/config/parsers/builder').status_code, 200)
        self.assertEqual(self._post('/config/parsers/builder/inspect', {}, self.dev).status_code, 302)

    def test_the_ai_card_is_admin_only_and_says_why_it_is_off(self):
        self._login(self.sec)
        html = self.client.get('/config/parsers/builder').get_data(as_text=True)
        self.assertNotIn('data-ai-card', html)
        self.assertIn('AI proposals are available to administrators', html)
        self._login(self.admin)
        with mock.patch('services.parser_builder_service.ai_step_state',
                        return_value={'available': False, 'reason_key': 'review_off',
                                      'reason': 'AI proposals are off because AI review is disabled.'}):
            html = self.client.get('/config/parsers/builder').get_data(as_text=True)
        self.assertIn('data-ai-card', html)
        self.assertIn('AI review is disabled', html)
        self.assertNotIn('data-ai-propose', html)              # no button while the step is off
        html = self.client.get('/config/parsers/builder').get_data(as_text=True)
        self.assertIn('data-ai-card', html)                     # part 2: visible, off, "not yet"
        self.assertNotIn('data-ai-propose', html)

    def test_the_builder_page_carries_its_configuration_for_the_page_script(self):
        self._login(self.admin)
        html = self.client.get('/config/parsers/builder').get_data(as_text=True)
        self.assertIn('data-parser-builder', html)
        self.assertIn('id="parserBuilderConfig"', html)
        self.assertIn('/config/parsers/builder/dry-run', html)
        self.assertIn('"transforms"', html)
        page = html.split('data-parser-builder', 1)[1].split('<script type="application/json"', 1)[0]
        self.assertNotIn('onclick=', page)
        self.assertNotIn('<script', page)                      # the page script lives in secops.js

    # -- inspect ---------------------------------------------------------------------------------------------------

    def test_inspect_returns_the_structure_and_a_first_guess(self):
        resp = self._post('/config/parsers/builder/inspect',
                          {'sample': (io.BytesIO(fixture('run-a.json')), 'run-a.json')})
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        data = resp.get_json()
        self.assertTrue(data['ok'])
        self.assertEqual(data['format'], 'json')
        self.assertIn('&#34;issues&#34;: [object ×3]', data['structure_html'])   # escaped by the template
        self.assertNotIn('SQL built from input', data['structure_html'])
        self.assertEqual(data['doc']['sections'][0]['findings_path'], '$.issues[*]')
        self.assertEqual(data['sample_bytes'], len(fixture('run-a.json')))

    def test_inspect_refuses_an_archive_and_points_to_the_coded_request(self):
        resp = self._post('/config/parsers/builder/inspect',
                          {'sample': (io.BytesIO(b'PK\x03\x04' + b'\x00' * 64), 'scan.acz')})
        self.assertEqual(resp.status_code, 422)
        data = resp.get_json()
        self.assertFalse(data['ok'])
        self.assertEqual(data['kind'], 'unsupported')
        self.assertIn('coded parser', data['error'])

    def test_inspect_caps_the_sample_and_needs_a_file(self):
        with mock.patch('services.parser_builder_service.PARSER_SAMPLE_MAX_BYTES', 64):
            resp = self._post('/config/parsers/builder/inspect',
                              {'sample': (io.BytesIO(fixture('run-a.json')), 'run-a.json')})
        self.assertEqual(resp.status_code, 413)
        self.assertEqual(resp.get_json()['kind'], 'too_large')
        resp = self._post('/config/parsers/builder/inspect', {})
        self.assertEqual(resp.status_code, 400)

    # -- dry run -----------------------------------------------------------------------------------------------------

    def test_dry_run_renders_the_report_writes_nothing_and_escapes_the_sample(self):
        before = self._counts()
        items = [{'rule': '<script>alert(1)</script>', 'file': 'a.py:1', 'level': 'high', 'message': 'm'},
                 {'rule': 'xss', 'file': 'b.py:2', 'level': 'moderate', 'message': 'm'}]
        content = json.dumps({'issues': items}).encode()
        resp = self._post('/config/parsers/builder/dry-run', {
            'sample': (io.BytesIO(content), 'r.json'),
            'second': (io.BytesIO(fixture('run-a.json')), 'run-a.json'),
            'definition': json.dumps(minimal_doc()), 'name': 'AcmeScan'})
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        data = resp.get_json()
        self.assertTrue(data['ok'])
        self.assertEqual(data['report']['total'], 2)
        self.assertEqual(data['report']['unrecognised_words'], {'moderate': 1})
        self.assertEqual(data['comparison']['second_total'], 3)
        html = data['html']
        self.assertNotIn('<script>alert(1)</script>', html)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', html)
        self.assertIn('moderate', html)
        self.assertIn('data-preview-row', html)
        self.assertEqual(self._counts(), before)

    def test_dry_run_reports_an_invalid_definition_and_a_bad_sample_as_data(self):
        doc = minimal_doc()
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'transforms': [{'op': 'regex'}]}
        resp = self._post('/config/parsers/builder/dry-run', {
            'sample': (io.BytesIO(fixture('run-a.json')), 'run-a.json'), 'definition': json.dumps(doc)})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertFalse(data['ok'])
        self.assertTrue(any('regex' in e for e in data['report']['errors']))
        resp = self._post('/config/parsers/builder/dry-run', {
            'sample': (io.BytesIO(b'{broken'), 'r.json'), 'definition': json.dumps(minimal_doc())})
        self.assertFalse(resp.get_json()['ok'])
        resp = self._post('/config/parsers/builder/dry-run', {
            'sample': (io.BytesIO(fixture('run-a.json')), 'run-a.json'), 'definition': '{not json'})
        self.assertEqual(resp.status_code, 400)

    def test_dry_run_can_return_the_whole_preview(self):
        items = [{'rule': f'r{i}', 'file': f'f{i}.py:{i}', 'level': 'low', 'message': 'm'} for i in range(30)]
        content = json.dumps({'issues': items}).encode()
        resp = self._post('/config/parsers/builder/dry-run', {
            'sample': (io.BytesIO(content), 'r.json'), 'definition': json.dumps(minimal_doc()), 'preview': 'all'})
        self.assertEqual(resp.get_json()['html'].count('data-preview-row'), 30)
        resp = self._post('/config/parsers/builder/dry-run', {
            'sample': (io.BytesIO(content), 'r.json'), 'definition': json.dumps(minimal_doc())})
        self.assertEqual(resp.get_json()['html'].count('data-preview-row'), 25)

    # -- coded request -----------------------------------------------------------------------------------------------

    def test_the_request_download_holds_no_sample_content(self):
        resp = self._post('/config/parsers/builder/request', {
            'sample': (io.BytesIO(fixture('run-a.json')), 'run-a.json'),
            'scanner': 'AcmeScan', 'version': '4.2.1', 'category': 'sca', 'reason': 'archive',
            'notes': 'rules.json holds the titles', 'definition': json.dumps(minimal_doc())})
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.assertIn('attachment', resp.headers.get('Content-Disposition', ''))
        self.assertIn('parser-request-AcmeScan', resp.headers.get('Content-Disposition', ''))
        body = resp.get_data(as_text=True)
        self.assertIn('# Coded parser request: AcmeScan', body)
        self.assertIn('rules.json holds the titles', body)
        self.assertIn('"issues": [object ×3]', body)
        self.assertNotIn('SQL built from input', body)
        self.assertNotIn('src/db.py', body)
        resp = self._post('/config/parsers/builder/request?format=json', {
            'scanner': 'AcmeScan', 'category': 'sca', 'reason': 'other', 'notes': ''})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()['scanner'], 'AcmeScan')
        self.assertIn('.json', resp.headers.get('Content-Disposition', ''))

    # -- the parsers page ----------------------------------------------------------------------------------------------

    def test_the_parsers_page_has_no_inline_handlers_and_links_to_the_builder(self):
        from models.native import NativeParserDefinition
        self.db.session.add(NativeParserDefinition(name='pb-v1', file_format='json', findings_path='$.a[*]',
                                                   field_mappings={'title': 't', 'severity': 's'},
                                                   severity_mapping={}, dedup_fields=[]))
        self.db.session.add(NativeParserDefinition(name='pb-v2', file_format='json', schema_version=2,
                                                   definition=minimal_doc(), dedup_fields=['unique_id_from_tool'],
                                                   revision=1, origin='manual'))
        self.db.session.commit()
        self._login(self.admin)
        html = self.client.get('/config/parsers').get_data(as_text=True)
        section = html.split('Unified Custom Parsers', 1)[1].split('Modals for Predefined Parsers', 1)[0]
        self.assertNotIn('onclick=', section)
        self.assertNotIn('runTest', html)
        self.assertIn('data-parser-test', html)
        self.assertIn('/config/parsers/builder', html)
        self.assertIn('/revisions', html)
        self.assertIn('v2', html)
        self._login(self.sec)
        html = self.client.get('/config/parsers').get_data(as_text=True)
        self.assertIn('/config/parsers/builder', html)        # sec_admin builds parsers too (K3 b is the AI step only)


if __name__ == '__main__':
    unittest.main()
