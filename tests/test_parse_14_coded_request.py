"""PARSE-14 part 4: the coded parser request package (plan §6). Synthetic data only.

The package (Markdown and JSON) describes the scanner and never carries the sample: not its content, not its name
(only the extension and the size), no preview row, no identity value, no severity-column value that is not a short
word. The administrator's notes have addresses and token shapes hidden. Its size is bounded.
"""
import io
import json
import os
import signal
import sys
import unittest
import zipfile
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from services import parser_builder_service as builder  # noqa: E402
from tests import pg_support  # noqa: E402

SECRET_TITLE = 'Hardcoded password in PaymentGatewayClient'
SAMPLE = json.dumps({'scan': {'id': 'run-7f3a'}, 'issues': [
    {'id': 'CUST-UID-001', 'title': SECRET_TITLE, 'level': 'severe',
     'file': '/builds/customer-bank/core/src/Pay.java:12', 'url': 'https://pay.customer-bank.example/api'},
    {'id': 'CUST-UID-001', 'title': 'SQL built from input', 'level': 'see https://pay.customer-bank.example/x',
     'file': '/builds/customer-bank/core/src/Db.java:40', 'url': 'https://pay.customer-bank.example/db'},
    {'id': 'CUST-UID-003', 'title': 'Weak hash', 'level': 'High', 'file': 'src/Hash.java:3', 'url': ''},
]}).encode()
DOC = {
    'schema_version': 2, 'file_format': 'json',
    'sections': [{'name': 'issues', 'findings_path': '$.issues[*]', 'scan_class': 'vulnerability',
                  'fields': {'title': 'title', 'severity': 'level', 'unique_id': 'id',
                             'file_path': {'path': 'file', 'transforms': [{'op': 'file_line', 'part': 'file'}]}},
                  'severity': {'mapping': {}, 'unknown': 'Info'}}],
    'dedup_fields': ['unique_id_from_tool'],
}
NOTES = ('Findings are in audit.fvdl, titles in a separate table. Ask jane.doe@customer-bank.example; the server is '
         'https://ssc.customer-bank.example/ssc/api and the token=abcdefghijklmnop1234 works.')
RAW_VALUES = (SECRET_TITLE, 'SQL built from input', 'CUST-UID-001', 'customer-bank', 'Pay.java', 'run-7f3a',
              'jane.doe', 'abcdefghijklmnop1234', 'customer-prod-scan')


def fortify_like_fpr():
    """A synthetic FPR-shaped archive: a ZIP with an FVDL document and a metatable (no real report)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        archive.writestr('audit.fvdl', '<FVDL><Vulnerabilities><Vulnerability><ClassInfo><Type>SQL Injection</Type>'
                                       '</ClassInfo><InstanceInfo><InstanceID>ABCDEF0123456789ABCDEF0123456789'
                                       '</InstanceID></InstanceInfo></Vulnerability></Vulnerabilities></FVDL>')
        archive.writestr('metatable', 'synthetic')
    return buffer.getvalue()


class PackageTests(unittest.TestCase):

    def package(self, **kwargs):
        shape = builder.structure(SAMPLE, 'json', 'customer-prod-scan.json')
        report = builder.dry_run(DOC, SAMPLE, 'customer-prod-scan.json')
        defaults = dict(scanner='AcmeScan', version='4.2.1', category='sast', reason='lookup_table', notes=NOTES,
                        structure=shape, attempted_doc=DOC, dry_run_report=report,
                        requested_by='admin@example.invalid', filenames=['customer-prod-scan.json'],
                        sample_bytes=len(SAMPLE), internal_domain='')
        defaults.update(kwargs)
        return builder.coded_request(**defaults)

    def test_no_value_of_the_sample_reaches_either_file(self):
        markdown, data = self.package()
        body = json.dumps(data, ensure_ascii=False)
        for raw in RAW_VALUES:
            self.assertNotIn(raw, markdown, raw)
            self.assertNotIn(raw, body, raw)
        self.assertIn('"issues": [object ×3]', markdown)               # the structure stays
        self.assertIn(f'.json, {len(SAMPLE)} bytes (not included in this request)', markdown)
        self.assertEqual(data['files'], [{'extension': 'json', 'bytes': len(SAMPLE)}])
        self.assertNotIn('preview', data['dry_run'])

    def test_the_dry_run_goes_in_as_numbers(self):
        markdown, data = self.package()
        run = data['dry_run']
        self.assertEqual(run['total'], 3)
        self.assertEqual(run['uid'], {'filled': 3, 'unique': 2, 'collision_groups': 1, 'collided_rows': 2})
        self.assertEqual(run['unrecognised_words'], {'severe': 1})     # a short word stays
        self.assertEqual(run['unrecognised_other'], 1)                 # a sentence in the column is only counted
        self.assertIn('Unrecognised severity words', markdown)

    def test_the_notes_are_redacted(self):
        markdown, data = self.package()
        self.assertIn('Findings are in audit.fvdl', data['notes'])
        self.assertIn('[EMAIL]', data['notes'])
        self.assertIn('https://[HOST-1]/ssc/…', data['notes'])
        self.assertIn('[REDACTED_SECRET]', data['notes'])

    def test_a_board_row_and_the_next_steps(self):
        markdown, data = self.package()
        self.assertIn('| PARSE-NN | AcmeScan (coded parser request', markdown)
        self.assertEqual(data['board_row'], markdown.split('## Board row', 1)[1].split('\n')[2])
        self.assertIn('docs/custom-parsers.md', markdown)
        self.assertIn('synthetic fixtures', markdown)
        self.assertIn('Findings reference a separate lookup table', markdown)

    def test_the_size_is_bounded(self):
        many = {f'key_{i:04d}_' + 'k' * 60: {'nested_' + 'n' * 60: i} for i in range(600)}
        content = json.dumps(many).encode()
        shape = builder.structure(content, 'json', 'big.json')
        huge_doc = json.loads(json.dumps(DOC))
        huge_doc['tags'] = ['x' * 70000]
        markdown, data = builder.coded_request(scanner='Big', structure=shape, attempted_doc=huge_doc,
                                               notes='n' * 10000, filenames=['big.json'], internal_domain='')
        self.assertLessEqual(len(markdown.encode('utf-8')), builder.REQUEST_MAX_BYTES)
        self.assertLessEqual(len(json.dumps(data, ensure_ascii=False).encode('utf-8')), builder.REQUEST_MAX_BYTES)
        self.assertIsNone(data['definition'])
        self.assertIn('definition left out', markdown)
        self.assertLessEqual(len(data['notes']), builder.REQUEST_NOTES_MAX_CHARS)

    def test_trimming_returns_when_two_lines_still_exceed_the_limit(self):
        shape = builder.Structure(format='json', lines=['x' * 10000, 'second', 'third', 'fourth'])

        def timed_out(_signum, _frame):
            raise AssertionError('coded_request did not finish trimming within two seconds')

        previous_handler = signal.signal(signal.SIGALRM, timed_out)
        previous_timer = signal.setitimer(signal.ITIMER_REAL, 2)
        try:
            with patch.object(builder, 'REQUEST_MAX_BYTES', 4096):
                markdown, data = builder.coded_request(scanner='Oversized', structure=shape)
        finally:
            signal.setitimer(signal.ITIMER_REAL, *previous_timer)
            signal.signal(signal.SIGALRM, previous_handler)

        self.assertEqual(data['structure']['lines'], [shape.lines[0], '… 3 more lines'])
        self.assertIn('… 3 more lines', markdown)
        self.assertGreater(len(markdown.encode('utf-8')), 4096)
        self.assertEqual(len(shape.lines), 4)

    def test_a_fitting_structure_is_kept_without_a_truncation_marker(self):
        shape = builder.Structure(format='json', lines=['first', 'second'])
        markdown, data = builder.coded_request(scanner='Fits', structure=shape)
        self.assertEqual(data['structure']['lines'], shape.lines)
        self.assertNotIn('more lines', markdown)


class RouteTests(unittest.TestCase):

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
        self.addCleanup(self.ctx.pop)
        self.addCleanup(db.session.remove)
        self.sec = User(id='cr-sec', name='S', email='s@cr.test'); self.sec.role = 'sec_admin'
        db.session.add(self.sec)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.sec.id); sess['_fresh'] = True

    def post(self, data, fmt=None):
        url = '/config/parsers/builder/request' + ('?format=json' if fmt else '')
        return self.client.post(url, data=data, content_type='multipart/form-data')

    def test_a_fortify_like_archive_becomes_a_request_without_its_content(self):
        fpr = fortify_like_fpr()
        resp = self.post({'sample': (io.BytesIO(fpr), 'customer-prod-scan.fpr'), 'scanner': 'Fortify SCA FPR',
                          'version': '24.2', 'category': 'sast', 'reason': 'archive', 'notes': NOTES}, fmt='json')
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        data = resp.get_json()
        self.assertEqual(data['files'], [{'extension': 'fpr', 'bytes': len(fpr)}])
        self.assertIsNone(data['structure'])
        body = resp.get_data(as_text=True)
        for raw in ('SQL Injection', 'ABCDEF0123456789ABCDEF0123456789', 'customer-prod-scan', 'jane.doe'):
            self.assertNotIn(raw, body)
        self.assertIn('parser-request-Fortify-SCA-FPR-', resp.headers['Content-Disposition'])

    def test_the_markdown_download_of_a_json_sample(self):
        resp = self.post({'sample': (io.BytesIO(SAMPLE), 'customer-prod-scan.json'), 'scanner': 'AcmeScan',
                          'category': 'sast', 'reason': 'other', 'notes': NOTES, 'definition': json.dumps(DOC)})
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.mimetype.startswith('text/markdown'))
        body = resp.get_data(as_text=True)
        for raw in RAW_VALUES:
            self.assertNotIn(raw, body, raw)
        self.assertIn('## Dry run of the definition tried (numbers only)', body)
        self.assertLessEqual(len(resp.get_data()), builder.REQUEST_MAX_BYTES)


if __name__ == '__main__':
    unittest.main()
