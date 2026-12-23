"""PARSE-06 (c): unrecognised severity words are kept on the import, not only logged.

NULL is "this parser reads no severity words", 0 "counted, none"; Dependency-Check, which writes its own
WARNING instead of calling flush (BUG-06), is counted the same way.
"""
import io
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'parsers'
TOKEN = 'parse06-token'


def _fixture(scanner, name, replace=None):
    text = (FIXTURES / scanner / name).read_text()
    for old, new in (replace or {}).items():
        assert old in text, (scanner, name, old)
        text = text.replace(old, new, 1)
    return text.encode()


class CollectorTestCase(unittest.TestCase):

    def test_reads_and_misses_are_collected_and_logging_is_unchanged(self):
        from services.parsers.severity_words import SeverityWords, collect_unrecognised
        words = SeverityWords('T', {'high': 'High'})
        with collect_unrecognised() as seen:
            tally = words.tally()
            self.assertEqual(tally.read('HIGH'), 'High')
            self.assertEqual(tally.read('bogus'), 'Info')
            tally.miss('')
            with self.assertLogs('services.parsers.severity_words', 'WARNING'):
                self.assertEqual(tally.flush('r.json'), 2)
            tally.read('bogus')                   # after a flush: still this import's
        self.assertTrue(seen.counted)
        self.assertEqual(dict(seen.words), {'bogus': 2, '': 1})
        self.assertEqual(seen.total, 3)

    def test_a_tally_with_nothing_unknown_is_counted_zero_and_no_tally_is_not_counted(self):
        from services.parsers.severity_words import SeverityWords, collect_unrecognised
        with collect_unrecognised() as seen:
            SeverityWords('T', {'high': 'High'}).tally().read('high')
        self.assertEqual((seen.counted, seen.total), (True, 0))
        with collect_unrecognised() as nothing:
            pass
        self.assertFalse(nothing.counted)

    def test_outside_a_collection_nothing_is_kept(self):
        from services.parsers.severity_words import SeverityWords, _COLLECTOR
        SeverityWords('T', {}).tally().read('x')
        self.assertIsNone(_COLLECTOR.get())

    def test_top_words_are_cleaned_and_capped(self):
        from services.parsers.severity_words import UnrecognisedWords
        seen = UnrecognisedWords()
        seen.words.update({f'w{i}': i + 1 for i in range(15)})
        seen.words['line\nbreak\x1b' + 'x' * 80] = 100
        top = seen.top()
        self.assertEqual(len(top), 10)
        first = next(iter(top))
        self.assertEqual(len(first), 40)
        self.assertNotIn('\n', first)
        self.assertEqual(top[first], 100)

    def test_the_validation_pass_is_not_counted_twice(self):
        from services.parsers.base import BaseScanParser
        from services.parsers.severity_words import SeverityWords, collect_unrecognised
        words = SeverityWords('Twice', {})

        class Twice(BaseScanParser):
            def describe_report(self, file_obj, filename):
                words.tally().read('odd')        # a validation that reads words too
                return True, True, [], {}

            def parse(self, file_obj, filename):
                words.tally().read('odd')
                return []
        with collect_unrecognised() as seen:
            Twice().parse_report(io.BytesIO(b'{}'), 'r.json')
        self.assertEqual(dict(seen.words), {'odd': 1})

    def test_dependency_check_writes_its_own_warning_and_is_still_counted(self):
        from services.parsers import _predefined_parsers
        from services.parsers.severity_words import collect_unrecognised
        parser = _predefined_parsers()['Dependency Check Scan']
        report = _fixture('Dependency Check Scan', 'findings.json', {'"severity": "MEDIUM"': '"severity": "GRAVE"'})
        with collect_unrecognised() as seen, \
                self.assertLogs('services.parsers.owasp_dep_check', 'WARNING') as log:
            parser.parse_report(io.BytesIO(report), 'dc.json')
        self.assertIn('DependencyCheckParser: severity words', log.output[0])   # its own line, unchanged
        self.assertTrue(seen.counted)
        self.assertEqual(dict(seen.words), {'grave': 1})


class ImportColumnsTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['API_KEY'] = TOKEN
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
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

    def _import(self, scan_type, content, filename, title='Scan', **extra):
        data = {'product_name': 'contoso', 'project_name': 'contoso-api', 'environment': 'Nightly',
                'scan_type': scan_type, 'test_title': title, 'service': 'api', 'close_old_findings': 'false',
                'file': (io.BytesIO(content), filename)}
        data.update(extra)
        resp = self.client.post('/api/v3/import-scan/', data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {TOKEN}'})
        self.assertEqual(resp.status_code, 201, resp.get_json())
        from models.native import NativeTestImport
        self.db.session.expire_all()
        return self.db.session.get(NativeTestImport, resp.get_json()['import_id'])

    def test_an_unknown_word_is_stored_on_the_import(self):
        report = _fixture('KICS Scan', 'findings.json', {'"severity": "LOW"': '"severity": "WEIRD"'})
        row = self._import('KICS Scan', report, 'kics.json')
        self.assertEqual(row.severity_unrecognised, 1)
        self.assertEqual(row.severity_unrecognised_words, {'weird': 1})
        from services.parsers import _predefined_parsers
        parsed = _predefined_parsers()['KICS Scan'].parse_report(io.BytesIO(report), 'kics.json').findings
        self.assertEqual(row.findings_parsed, len(parsed))

    def test_known_words_store_zero(self):
        row = self._import('KICS Scan', _fixture('KICS Scan', 'findings.json'), 'kics.json')
        self.assertEqual((row.severity_unrecognised, row.severity_unrecognised_words), (0, None))

    def test_a_parser_without_severity_words_stores_null(self):
        report = _fixture('Gitleaks Scan', sorted(p.name for p in (FIXTURES / 'Gitleaks Scan').iterdir()
                                                  if p.suffix == '.json' and not p.name.startswith('empty')
                                                  and not p.name.endswith('.expected.json'))[0])
        row = self._import('Gitleaks Scan', report, 'gitleaks.json')
        self.assertIsNone(row.severity_unrecognised)
        self.assertGreater(row.findings_parsed, 0)

    def test_migration_165_runs_twice(self):
        from services.migration_service import _migrate_165_add_import_parser_health as m165
        m165(self.app)
        m165(self.app)
        row = self._import('KICS Scan', _fixture('KICS Scan', 'findings.json'), 'kics.json')
        self.assertEqual(row.severity_unrecognised, 0)


if __name__ == '__main__':
    unittest.main()
