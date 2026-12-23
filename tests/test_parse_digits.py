"""PARSE-DIGITS: a run of digits in a report is never turned into an int unbounded.

`int()` raises ValueError on more than 4300 digits (`sys.get_int_max_str_digits()`), so one hostile CWE id, line
number or ZAP `cweid` used to fail the whole parse with a 500. A CWE id is now at most six digits and a line number at
most nine; a longer run is unreadable and reads as absent, the way a value that is not a number already did.

Pure Python: no database, no app.
"""
import io
import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import parser_fixtures as fx  # noqa: E402
from tests.parser_fuzz import _Doc  # noqa: E402
from services.parsers import _predefined_parsers  # noqa: E402
from services.parsers.base import report_line_number  # noqa: E402
from services.parsers.sast_common import cwe_number, rule_title  # noqa: E402
from services.parsers.universal_v2 import run_definition  # noqa: E402

HOSTILE = '9' * 5000


def parse(key, raw, name='report.json'):
    return _predefined_parsers()[key].parse_report(io.BytesIO(raw), name)


class CweNumberTest(unittest.TestCase):

    def test_a_cwe_id_of_5000_digits_is_unreadable(self):
        for value in (HOSTILE, f'CWE-{HOSTILE}', f'CWE_{HOSTILE}', f'cwe {HOSTILE}', f'CWE-{HOSTILE}: SQL Injection'):
            with self.subTest(value=value[:12]):
                self.assertEqual(cwe_number(value), '')

    def test_the_bound_is_six_digits_and_a_longer_run_is_not_cut(self):
        self.assertEqual(cwe_number('123456'), '123456')
        self.assertEqual(cwe_number('1234567'), '')
        self.assertEqual(cwe_number('CWE-1234567'), '')

    def test_normal_values_read_as_before(self):
        for value, expected in ((89, '89'), ('89', '89'), ('CWE-89', '89'), ('CWE-089', '89'), ('cwe_79', '79'),
                                ('CWE-89: SQL Injection', '89'), ('89 foo', '89'), ('1234', '1234'),
                                (0, ''), ('0', ''), (-1, ''), (None, ''), (True, ''), ('none', ''), ('', '')):
            with self.subTest(value=value):
                self.assertEqual(cwe_number(value), expected)

    def test_a_rule_title_with_such_a_label_has_no_cwe_prefix(self):
        title = rule_title('rules.some-rule', [f'CWE-{HOSTILE}: Improper Neutralization'], 'fallback')
        self.assertNotIn('CWE-', title)
        self.assertNotIn('9999', title)
        self.assertEqual(rule_title('rules.some-rule', ['CWE-89: SQL Injection'], 'fallback'), 'CWE-89: SQL Injection')
        self.assertEqual(rule_title('a', ['CWE-079'], 'Reflected input. Escape it.'),
                         'CWE-79: Reflected input.')


class ReportLineNumberTest(unittest.TestCase):

    def test_values(self):
        for value, expected in (('42', 42), (42, 42), ('007', 7), ('0', 0), ('999999999', 999999999),
                                ('9999999999', None), (HOSTILE, None), ('\u00b2', None), ('4.0', None), ('-1', None),
                                ('', None), (None, None), (0, None), (False, None), ([], None)):
            with self.subTest(value=value if len(str(value)) < 20 else 'long'):
                self.assertEqual(report_line_number(value), expected)


class SemgrepAndSonarTest(unittest.TestCase):

    def test_semgrep_cwe_of_5000_digits_parses_and_leaves_the_cwe_unread(self):
        key = 'Semgrep JSON Report'
        doc = _Doc(fx.read_fixture(key, 'findings.json'), 'json')
        clean = parse(key, fx.read_fixture(key, 'findings.json'), 'findings.json')
        raw = doc.with_value(('results', 0, 'extra', 'metadata', 'cwe'), [f'CWE-{HOSTILE}: Improper Neutralization'])
        result = parse(key, raw, 'findings.json')
        self.assertEqual(len(result.findings), len(clean.findings))
        first = result.findings[0]
        self.assertEqual(first.cwe, '')
        self.assertNotIn('9999', first.title)
        self.assertEqual(clean.findings[0].cwe, '89')
        # The other findings are read exactly as before.
        self.assertEqual([f.unique_id_from_tool for f in result.findings],
                         [f.unique_id_from_tool for f in clean.findings])
        self.assertEqual([f.cwe for f in result.findings[1:]], [f.cwe for f in clean.findings[1:]])


class UniversalV2LineTest(unittest.TestCase):

    @staticmethod
    def document():
        return {
            'schema_version': 2,
            'file_format': 'json',
            'sections': [{
                'name': 'issues',
                'findings_path': '$.issues[*]',
                'scan_class': 'vulnerability',
                'fields': {'title': 'rule', 'severity': 'level', 'description': 'message',
                           'file_path': {'path': 'file', 'transforms': [{'op': 'file_line', 'part': 'file'}]},
                           'line': {'path': 'file', 'transforms': [{'op': 'file_line', 'part': 'line'}]},
                           'unique_id': {'concat': ['{rule}', '|', '{file}']}},
                'severity': {'mapping': {'high': 'High'}, 'unknown': 'Info'},
            }],
            'dedup_fields': ['unique_id_from_tool'],
        }

    def run_files(self, *files):
        issues = [{'rule': f'r{i}', 'level': 'high', 'message': 'm', 'file': name} for i, name in enumerate(files)]
        run = run_definition(self.document(), json.dumps({'issues': issues}).encode(), 'report.json')
        return [(f.file_path, f.line) for f in run.findings]

    def test_a_line_of_5000_digits_parses_and_leaves_the_line_unread(self):
        out = self.run_files(f'src/a.py:{HOSTILE}')
        self.assertEqual(len(out), 1)
        file_path, line = out[0]
        self.assertIsNone(line)
        # An unreadable line is a non-match, which reads the whole text as the file (as `noline.go` does).
        self.assertEqual(file_path, f'src/a.py:{HOSTILE}')

    def test_a_column_of_5000_digits_after_a_readable_line_is_still_a_line(self):
        self.assertEqual(self.run_files(f'src/a.py:12:{HOSTILE}'), [('src/a.py', 12)])

    def test_normal_values_read_as_before(self):
        self.assertEqual(self.run_files('src/a.py:12', 'C:\\x\\b.cs:7', 'noline.go', 'a:b:3', 'a.py:12:4',
                                        'big.py:999999999', 'toobig.py:9999999999'),
                         [('src/a.py', 12), ('C:\\x\\b.cs', 7), ('noline.go', None), ('a:b', 3), ('a.py', 12),
                          ('big.py', 999999999), ('toobig.py:9999999999', None)])


class SecretsAndZapTest(unittest.TestCase):

    def test_gitleaks_start_line_of_5000_digits_leaves_the_line_unread(self):
        key = 'Gitleaks Scan'
        doc = _Doc(fx.read_fixture(key, 'findings.json'), 'json')
        clean = parse(key, fx.read_fixture(key, 'findings.json'), 'findings.json')
        result = parse(key, doc.with_value((0, 'StartLine'), HOSTILE), 'findings.json')
        self.assertEqual(len(result.findings), len(clean.findings))
        self.assertIsNone(result.findings[0].line)
        self.assertEqual(clean.findings[0].line, 14)
        self.assertEqual([f.line for f in result.findings[1:]], [f.line for f in clean.findings[1:]])

    def test_trufflehog_line_of_5000_digits_leaves_the_line_unread(self):
        key = 'Trufflehog Scan'
        raw = fx.read_fixture(key, 'findings.jsonl')
        clean = parse(key, raw, 'findings.jsonl')
        items = [json.loads(line) for line in raw.decode().splitlines() if line.strip()]
        self.assertEqual(clean.findings[0].line, items[0]['SourceMetadata']['Data']['Filesystem']['line'])
        items[0]['SourceMetadata']['Data']['Filesystem']['line'] = HOSTILE
        result = parse(key, '\n'.join(json.dumps(i) for i in items).encode(), 'findings.jsonl')
        self.assertEqual(len(result.findings), len(clean.findings))
        self.assertIsNone(result.findings[0].line)
        self.assertEqual([f.line for f in result.findings[1:]], [f.line for f in clean.findings[1:]])

    def test_zap_cweid_of_5000_digits_parses_and_leaves_the_cwe_unread(self):
        key = 'ZAP Scan'
        raw = fx.read_fixture(key, 'findings.xml')
        clean = parse(key, raw, 'findings.xml')
        hostile = raw.replace(b'<cweid>79</cweid>', b'<cweid>' + HOSTILE.encode() + b'</cweid>', 1)
        self.assertNotEqual(hostile, raw)
        result = parse(key, hostile, 'findings.xml')
        self.assertEqual(len(result.findings), len(clean.findings))
        self.assertIn('79', [f.cwe for f in clean.findings])
        self.assertEqual([f.cwe for f in result.findings if f.cwe == HOSTILE], [])
        self.assertLess(sum(1 for f in result.findings if f.cwe == '79'), sum(1 for f in clean.findings if f.cwe == '79'))

    def test_zap_unicode_digit_cweid_does_not_raise(self):
        key = 'ZAP Scan'
        raw = fx.read_fixture(key, 'findings.xml')
        hostile = raw.replace(b'<cweid>79</cweid>', '<cweid>\u00b2</cweid>'.encode(), 1)
        result = parse(key, hostile, 'findings.xml')
        self.assertEqual(len(result.findings), len(parse(key, raw, 'findings.xml').findings))


class UniversalV1LineTest(unittest.TestCase):

    def test_a_v1_definition_reads_a_hostile_line_as_absent(self):
        from services.parsers.universal import UniversalParser
        directory = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'parsers-universal',
                                 'json-jsonpath')
        with open(os.path.join(directory, 'definition.json'), 'rb') as fh:
            definition = types.SimpleNamespace(is_active=True, **json.loads(fh.read()))
        with open(os.path.join(directory, 'report.json'), 'rb') as fh:
            report = json.loads(fh.read())
        clean = UniversalParser(definition).parse_report(io.BytesIO(json.dumps(report).encode()), 'report.json')
        self.assertTrue(any(f.line is not None for f in clean.findings), 'the fixture must carry a line')
        report['vulns'][0]['line'] = HOSTILE
        result = UniversalParser(definition).parse_report(io.BytesIO(json.dumps(report).encode()), 'report.json')
        self.assertEqual(len(result.findings), len(clean.findings))
        self.assertIsNone(result.findings[0].line)
        self.assertEqual([f.line for f in result.findings[1:]], [f.line for f in clean.findings[1:]])


if __name__ == '__main__':
    unittest.main()
