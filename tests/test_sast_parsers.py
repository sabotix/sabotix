"""PARSE-01 — the JSON SAST parsers: Semgrep JSON Report, Bandit Scan, Gosec Scanner, SonarQube Scan.

The rules every parser shares (catalog, hash fields, fixtures, rejection) are in
`tests/test_parser_contract.py`; this file is each tool's own field mapping,
identity, severity table and report-completeness semantics. Pure Python.
"""
import io
import json
import logging
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import parser_fixtures as fx
from services.parsers import ParseError, _predefined_parsers


def _fixture_json(key, name='findings.json'):
    return json.loads(fx.read_fixture(key, name))


def _parse(key, data, filename='report.json'):
    parser = _predefined_parsers()[key]
    return parser.parse_report(io.BytesIO(json.dumps(data).encode()), filename)


def _identity(findings):
    return sorted((f.unique_id_from_tool, f.severity, f.title, f.file_path, f.line) for f in findings)


class _SastParserCase:
    """Shared checks; mixed into a TestCase per parser so this class is not collected itself."""
    KEY = None
    #: Name of the list inside the report that holds the findings.
    RESULTS = None

    def findings(self, data=None):
        result = _parse(self.KEY, data if data is not None else _fixture_json(self.KEY))
        self.assertIs(result.format_valid, True, result.diagnostics)
        return result.findings

    def by_uid(self, data=None):
        return {f.unique_id_from_tool: f for f in self.findings(data)}

    def test_row_order_does_not_change_the_result(self):
        data = _fixture_json(self.KEY)
        reordered = json.loads(json.dumps(data))
        reordered[self.RESULTS].reverse()
        self.assertEqual(_identity(self.findings(data)), _identity(self.findings(reordered)))

    def test_parse_rejects_what_is_not_json_with_a_parse_error(self):
        parser = _predefined_parsers()[self.KEY]
        for payload in (b'', b'{"results": [', b'not json'):
            with self.subTest(payload=payload):
                with self.assertRaises(ParseError):
                    parser.parse(io.BytesIO(payload), 'broken.json')

    def assert_unrecognised_severity_reads_as_info_and_warns_once(self, data, word):
        with self.assertLogs('services.parsers', level='WARNING') as logs:
            findings = self.findings(data)
        self.assertTrue(all(f.severity == 'Info' for f in findings))
        warnings = [r for r in logs.records if r.levelno == logging.WARNING and word.lower() in r.getMessage().lower()]
        self.assertEqual(len(warnings), 1, [r.getMessage() for r in logs.records])
        self.assertIn(str(len(findings)), warnings[0].getMessage())


# ---------------------------------------------------------------------------
# Semgrep JSON Report
# ---------------------------------------------------------------------------

class SemgrepJsonParserTest(_SastParserCase, unittest.TestCase):
    KEY = 'Semgrep JSON Report'
    RESULTS = 'results'
    SQLI = 'python.lang.security.audit.formatted-sql-query.formatted-sql-query'

    def test_fields(self):
        f = self.by_uid()[f'{self.SQLI}|src/app/db.py|42']
        self.assertEqual(f.severity, 'High')
        self.assertEqual(f.file_path, 'src/app/db.py')
        self.assertEqual(f.line, 42)
        self.assertEqual(f.cwe, '89')
        self.assertEqual(f.title, "CWE-89: SQL Injection")
        self.assertIn('Detected possible formatted SQL query', f.description)
        self.assertIn('https://owasp.org/Top10/A03_2021-Injection', f.refs)
        self.assertIn('OWASP-A03:2021', f.tags)
        self.assertNotIn('OWASP-A01:2017', f.tags)
        self.assertIn('semgrep', f.tags)
        self.assertIn('semgrep-confidence:high', f.tags)
        self.assertIn(self.SQLI, f.description)

    def test_fix_becomes_the_mitigation_and_a_string_cwe_is_read(self):
        f = next(f for f in self.findings() if f.file_path == 'src/app/auth.py')
        self.assertIn('hashlib.sha256(data)', f.mitigation)
        self.assertEqual(f.cwe, '328')
        self.assertEqual(f.severity, 'Medium')

    def test_severity_table(self):
        table = {'CRITICAL': 'Critical', 'ERROR': 'High', 'HIGH': 'High', 'WARNING': 'Medium',
                 'MEDIUM': 'Medium', 'INFO': 'Low', 'LOW': 'Low', 'INVENTORY': 'Info', 'EXPERIMENT': 'Info',
                 'error': 'High'}
        for word, expected in table.items():
            data = _fixture_json(self.KEY)
            data['results'] = data['results'][:1]
            data['results'][0]['extra']['severity'] = word
            with self.subTest(word=word):
                self.assertEqual(self.findings(data)[0].severity, expected)

    def test_unrecognised_severity(self):
        data = _fixture_json(self.KEY)
        for r in data['results']:
            r['extra']['severity'] = 'SEVERE'
        self.assert_unrecognised_severity_reads_as_info_and_warns_once(data, 'SEVERE')

    def test_rule_and_location_are_the_identity_without_a_fingerprint(self):
        uids = set(self.by_uid())
        self.assertIn(f'{self.SQLI}|src/app/reports.py|17', uids)
        self.assertEqual(len(uids), 4)

    def test_a_real_fingerprint_is_the_identity(self):
        data = _fixture_json(self.KEY)
        data['results'][0]['extra']['fingerprint'] = 'a1b2c3d4e5f6_0'
        uids = set(self.by_uid(data))
        self.assertIn(f'{self.SQLI}|a1b2c3d4e5f6_0', uids)

    # -- SAST-05: the identity follows the code, not its line number ---------------------------------------------

    def _with_lines(self, line, text):
        data = _fixture_json(self.KEY)
        data['results'] = data['results'][:1]
        data['results'][0]['start']['line'] = line
        data['results'][0]['end']['line'] = line
        data['results'][0]['extra']['lines'] = text
        return data

    def _identity_of(self, line, text):
        finding, = self.findings(self._with_lines(line, text))
        return finding.sast_identity

    def test_the_identity_is_set_from_the_matched_text(self):
        from services.parsers.sast_common import sast_identity
        finding, = self.findings(self._with_lines(42, '    cur.execute("SELECT " + name)'))
        self.assertEqual(finding.sast_identity, sast_identity(
            'semgrep_json', self.SQLI, 'src/app/db.py', 'cur.execute("SELECT " + name)'))
        self.assertEqual(len(finding.sast_identity), 64)

    def test_the_identity_survives_a_moved_line_and_changes_with_the_text(self):
        text = '    cur.execute("SELECT " + name)'
        self.assertEqual(self._identity_of(42, text), self._identity_of(47, text))
        self.assertNotEqual(self._identity_of(42, text), self._identity_of(42, '    cur.execute("DELETE " + name)'))

    def test_no_line_text_no_identity(self):
        # The fixture's own rows read "requires login", Semgrep's word for text a logged-out run does not get.
        self.assertEqual({f.sast_identity for f in self.findings()}, {''})
        self.assertEqual(self._identity_of(42, ''), '')
        self.assertEqual(self._identity_of(42, 'Requires Login'), '')

    def test_the_uid_and_title_are_untouched_by_the_identity(self):
        finding, = self.findings(self._with_lines(42, 'cur.execute(q)'))
        self.assertEqual(finding.unique_id_from_tool, f'{self.SQLI}|src/app/db.py|42')
        self.assertEqual(finding.title, 'CWE-89: SQL Injection')

    def test_two_matches_of_one_rule_on_one_line_are_one_finding(self):
        data = _fixture_json(self.KEY)
        twin = json.loads(json.dumps(data['results'][0]))
        twin['start']['col'] += 30
        data['results'].append(twin)
        self.assertEqual(len(self.findings(data)), 4)

    def test_ignored_results_are_findings_that_carry_their_suppression(self):
        # PARSE-08 (part 2): a match a nosemgrep comment covers used to be dropped; it is now a finding with its
        # suppression, and the import makes it a false positive (tests/test_parse_08_part2.py).
        data = _fixture_json(self.KEY)
        data['results'][0]['extra']['is_ignored'] = True
        found = self.by_uid(data)
        self.assertEqual(len(found), 4)
        ignored = found[f'{self.SQLI}|src/app/db.py|42']
        self.assertEqual((ignored.suppression['state'], ignored.suppression['kinds']), ('suppressed', ['inSource']))
        self.assertEqual(sum(1 for f in found.values() if f.suppression is not None), 1)

    def test_paths_are_repository_relative(self):
        data = _fixture_json(self.KEY)
        data['results'][0]['path'] = '/workspace/src/src/app/db.py'
        data['results'][1]['path'] = './src/app/reports.py'
        paths = {f.file_path for f in self.findings(data)}
        self.assertIn('src/app/db.py', paths)
        self.assertIn('src/app/reports.py', paths)

    def test_a_real_snippet_is_escaped_into_the_description(self):
        data = _fixture_json(self.KEY)
        data['results'][0]['extra']['lines'] = 'cur.execute("<b>%s</b>" % q)'
        f = self.by_uid(data)[f'{self.SQLI}|src/app/db.py|42']
        self.assertIn('&lt;b&gt;', f.description)
        self.assertNotIn('<b>', f.description)
        self.assertNotIn('requires login', self.by_uid()[f'{self.SQLI}|src/app/db.py|42'].description)

    def test_metadata_of_the_wrong_type_is_ignored_not_a_500(self):
        for field in ('cwe', 'owasp', 'references'):
            for value in (1, True, {'a': 1}, None):
                data = _fixture_json(self.KEY)
                data['results'][0]['extra']['metadata'][field] = value
                with self.subTest(field=field, value=value):
                    self.assertEqual(len(self.findings(data)), 4)

    def test_completeness(self):
        clean = _fixture_json(self.KEY, 'empty.json')
        self.assertIs(_parse(self.KEY, clean).scan_complete, True)

        no_paths = dict(clean)
        no_paths.pop('paths')
        self.assertIsNone(_parse(self.KEY, no_paths).scan_complete)

        failed = dict(clean, errors=[{'code': 2, 'level': 'error', 'type': 'SemgrepError',
                                      'message': 'invalid configuration'}])
        result = _parse(self.KEY, failed)
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)

        partial = dict(clean, errors=[{'code': 3, 'level': 'warn', 'type': ['PartialParsing', []],
                                       'message': 'Syntax error', 'path': 'src/app/legacy.py'}])
        self.assertIs(_parse(self.KEY, partial).scan_complete, True)

    def test_other_shapes_are_not_semgrep(self):
        for data in ({'results': [{'source': {'path': 'x'}, 'packages': []}]},  # OSV-Scanner
                     {'results': [{'check_id': 'x'}]},                          # no path/start
                     {'results': 'nope', 'paths': {}},
                     {'version': '1.0'}):
            with self.subTest(data=data):
                self.assertIs(_parse(self.KEY, data).format_valid, False)


# ---------------------------------------------------------------------------
# Bandit
# ---------------------------------------------------------------------------

class BanditParserTest(_SastParserCase, unittest.TestCase):
    KEY = 'Bandit Scan'
    RESULTS = 'results'

    def test_fields(self):
        f = self.by_uid()['B602|app/tasks.py|31']
        self.assertEqual(f.severity, 'High')
        self.assertEqual(f.file_path, 'app/tasks.py')
        self.assertEqual(f.line, 31)
        self.assertEqual(f.cwe, '78')
        self.assertEqual(f.title, 'B602: subprocess call with shell=True identified, security issue.')
        self.assertIn('subprocess.Popen(cmd, shell=True)', f.description)
        self.assertIn('bandit.readthedocs.io', f.refs)
        self.assertIn('bandit', f.tags)
        self.assertIn('bandit-confidence:high', f.tags)

    # -- SAST-05: the identity follows the code, not its line number ---------------------------------------------

    def _with_code(self, line, code, line_range=None):
        data = _fixture_json(self.KEY)
        data['results'] = data['results'][:1]
        item = data['results'][0]
        item['line_number'] = line
        item['line_range'] = line_range or [line]
        item['code'] = code
        return data

    def _identity_of(self, line, code, line_range=None):
        finding, = self.findings(self._with_code(line, code, line_range))
        return finding.sast_identity

    def test_the_identity_is_the_flagged_line_without_its_number_or_neighbours(self):
        from services.parsers.sast_common import sast_identity
        finding = self.by_uid()['B602|app/tasks.py|31']   # code: "30 def run(cmd):\n31     subprocess.Popen(...)\n32 \n"
        self.assertEqual(finding.sast_identity, sast_identity(
            'bandit', 'B602', 'app/tasks.py', 'subprocess.Popen(cmd, shell=True)'))
        self.assertEqual(len(finding.sast_identity), 64)

    def test_the_identity_survives_a_moved_line_and_changes_with_the_text(self):
        before = self._identity_of(31, '30 def run(cmd):\n31     subprocess.Popen(cmd, shell=True)\n32 \n')
        # Two lines lower, other neighbours, a three-digit line number: the same code.
        after = self._identity_of(
            102, '101 import os\n102     subprocess.Popen(cmd, shell=True)\n103     return 1\n')
        self.assertEqual(before, after)
        self.assertNotEqual(before, self._identity_of(
            31, '30 def run(cmd):\n31     subprocess.Popen(cmd, shell=False)\n32 \n'))

    def test_a_multi_line_range_is_read_as_one_region(self):
        code = '25     try:\n26     except:\n27         pass\n28 \n'
        from services.parsers.sast_common import sast_identity
        self.assertEqual(self._identity_of(26, code, [26, 27]),
                         sast_identity('bandit', 'B602', 'app/tasks.py', 'except: pass'))

    def test_no_line_text_no_identity(self):
        self.assertEqual(self._identity_of(31, ''), '')
        self.assertEqual(self._identity_of(31, '30 def run(cmd):\n32 \n'), '')   # the flagged line is not in it
        self.assertEqual(self._identity_of(31, '31 \n'), '')                      # a blank line is no text
        data = self._with_code(31, 'x')
        del data['results'][0]['code']
        self.assertEqual(self.findings(data)[0].sast_identity, '')

    def test_the_uid_is_untouched_by_the_identity(self):
        finding, = self.findings(self._with_code(31, '31     subprocess.Popen(cmd, shell=True)\n'))
        self.assertEqual(finding.unique_id_from_tool, 'B602|app/tasks.py|31')

    def test_same_test_in_two_files_is_two_findings(self):
        uids = set(self.by_uid())
        self.assertIn('B602|app/admin.py|12', uids)
        self.assertEqual(len(uids), 4)

    def test_severity_table(self):
        for word, expected in {'HIGH': 'High', 'MEDIUM': 'Medium', 'LOW': 'Low', 'UNDEFINED': 'Info',
                               'high': 'High'}.items():
            data = _fixture_json(self.KEY)
            data['results'] = data['results'][:1]
            data['results'][0]['issue_severity'] = word
            with self.subTest(word=word):
                self.assertEqual(self.findings(data)[0].severity, expected)

    def test_unrecognised_severity(self):
        data = _fixture_json(self.KEY)
        for r in data['results']:
            r['issue_severity'] = 'SEVERE'
        self.assert_unrecognised_severity_reads_as_info_and_warns_once(data, 'SEVERE')

    def test_completeness(self):
        clean = _fixture_json(self.KEY, 'empty.json')
        self.assertIs(_parse(self.KEY, clean).scan_complete, True)

        errored = dict(clean, errors=[{'filename': './app/legacy.py', 'reason': 'syntax error while parsing AST'}])
        result = _parse(self.KEY, errored)
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)
        self.assertTrue(any('app/legacy.py' in d for d in result.diagnostics), result.diagnostics)

        no_metrics = {'results': []}
        self.assertIsNone(_parse(self.KEY, no_metrics).scan_complete)

    def test_other_shapes_are_not_bandit(self):
        for data in ({'results': [{'check_id': 'x', 'path': 'a.py'}]},   # Semgrep
                     {'results': [{'source': {}, 'packages': []}]},       # OSV
                     {'metrics': {}},
                     {'results': {}}):
            with self.subTest(data=data):
                self.assertIs(_parse(self.KEY, data).format_valid, False)


# ---------------------------------------------------------------------------
# Gosec
# ---------------------------------------------------------------------------

class GosecParserTest(_SastParserCase, unittest.TestCase):
    KEY = 'Gosec Scanner'
    RESULTS = 'Issues'

    def test_fields(self):
        f = self.by_uid()['G201|/src/internal/store/users.go|42']
        self.assertEqual(f.severity, 'Medium')
        self.assertEqual(f.file_path, '/src/internal/store/users.go')
        self.assertEqual(f.line, 42)
        self.assertEqual(f.cwe, '89')
        self.assertEqual(f.title, 'G201: SQL string formatting')
        self.assertIn('db.Query(q)', f.description)
        self.assertIn('https://cwe.mitre.org/data/definitions/89.html', f.refs)
        self.assertIn('gosec', f.tags)
        self.assertIn('gosec-confidence:high', f.tags)

    # -- SAST-05: the identity follows the code, not its line number ---------------------------------------------

    def _with_code(self, line, code, rule_index=0):
        data = _fixture_json(self.KEY)
        data['Issues'] = data['Issues'][rule_index:rule_index + 1]
        data['Issues'][0]['line'] = line
        data['Issues'][0]['code'] = code
        return data

    def _identity_of(self, line, code, rule_index=0):
        finding, = self.findings(self._with_code(line, code, rule_index))
        return finding.sast_identity

    def test_the_identity_is_the_flagged_line_without_its_number_or_neighbours(self):
        from services.parsers.sast_common import sast_identity
        finding = self.by_uid()['G201|/src/internal/store/users.go|42']
        self.assertEqual(finding.sast_identity, sast_identity(
            'gosec', 'G201', '/src/internal/store/users.go', 'rows, err := db.Query(q)'))

    def test_the_identity_survives_a_moved_line_and_changes_with_the_text(self):
        before = self._identity_of('42', '41: \tq := build()\n42: \trows, err := db.Query(q)\n')
        after = self._identity_of('142', '141: \tother()\n142: \trows, err := db.Query(q)\n143: }\n')
        self.assertEqual(before, after)
        self.assertNotEqual(before, self._identity_of('42', '42: \trows, err := db.QueryRow(q)\n'))

    def test_a_line_range_is_read_as_one_region(self):
        from services.parsers.sast_common import sast_identity
        code = '19: \n20: const (\n21: \tpassword = "example-not-real"\n22: )\n23: \n'
        self.assertEqual(self._identity_of('20-22', code, 2), sast_identity(
            'gosec', 'G101', '/src/cmd/server/main.go', 'const ( password = "example-not-real" )'))

    def test_an_older_report_writes_the_flagged_line_alone_without_a_number(self):
        from services.parsers.sast_common import sast_identity
        self.assertEqual(self._identity_of('15', 'h := md5.New()', 1), sast_identity(
            'gosec', 'G401', '/src/internal/auth/hash.go', 'h := md5.New()'))
        self.assertEqual(self._identity_of('15', 'h := md5.New()', 1), self._identity_of('18', 'h := md5.New()', 1))

    def test_no_line_text_no_identity(self):
        self.assertEqual(self._identity_of('42', ''), '')
        self.assertEqual(self._identity_of('42', '41: \tq := build()\n43: }\n'), '')   # the flagged line is not in it
        self.assertEqual(self._identity_of('42', '42: \n'), '')
        data = self._with_code('42', 'x')
        del data['Issues'][0]['code']
        self.assertEqual(self.findings(data)[0].sast_identity, '')

    def test_the_uid_is_untouched_by_the_identity(self):
        finding, = self.findings(self._with_code('42', '42: \trows, err := db.Query(q)\n'))
        self.assertEqual(finding.unique_id_from_tool, 'G201|/src/internal/store/users.go|42')

    def test_a_line_range_starts_at_its_first_line(self):
        f = next(f for f in self.findings() if f.unique_id_from_tool.startswith('G101|'))
        self.assertEqual(f.line, 20)
        self.assertEqual(f.unique_id_from_tool, 'G101|/src/cmd/server/main.go|20')

    def test_severity_table(self):
        for word, expected in {'HIGH': 'High', 'MEDIUM': 'Medium', 'LOW': 'Low', 'high': 'High'}.items():
            data = _fixture_json(self.KEY)
            data['Issues'] = data['Issues'][:1]
            data['Issues'][0]['severity'] = word
            with self.subTest(word=word):
                self.assertEqual(self.findings(data)[0].severity, expected)

    def test_unrecognised_severity(self):
        data = _fixture_json(self.KEY)
        for r in data['Issues']:
            r['severity'] = 'SEVERE'
        self.assert_unrecognised_severity_reads_as_info_and_warns_once(data, 'SEVERE')

    def test_suppressed_issues_are_findings_that_carry_their_suppression(self):
        # PARSE-08 (part 2): a `#nosec` issue used to be dropped; it is now a finding with its suppression, and
        # the import makes it a false positive (tests/test_parse_08_part2.py).
        data = _fixture_json(self.KEY)
        data['Issues'][0]['nosec'] = True
        data['Issues'][1]['suppressions'] = [{'kind': 'inSource', 'justification': 'reviewed'}]
        found = self.findings(data)
        self.assertEqual(len(found), 4)
        suppressed = [f for f in found if f.suppression is not None]
        self.assertEqual(len(suppressed), 2)
        self.assertEqual({f.suppression['state'] for f in suppressed}, {'suppressed'})
        self.assertEqual(sorted(f.suppression['justification'] for f in suppressed), ['', 'reviewed'])

    def test_a_cwe_of_zero_is_no_cwe(self):
        data = _fixture_json(self.KEY)
        data['Issues'][0]['cwe'] = {'id': '0', 'url': ''}
        self.assertEqual(self.by_uid(data)['G201|/src/internal/store/users.go|42'].cwe, '')

    def test_completeness(self):
        clean = _fixture_json(self.KEY, 'empty.json')
        self.assertIs(_parse(self.KEY, clean).scan_complete, True)

        broken_build = dict(clean, **{'Golang errors': {'/src/internal/x.go': [
            {'line': 3, 'column': 2, 'error': 'undefined: foo'}]}})
        result = _parse(self.KEY, broken_build)
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)

        no_stats = {'Issues': [], 'Golang errors': {}}
        self.assertIsNone(_parse(self.KEY, no_stats).scan_complete)

    def test_other_shapes_are_not_gosec(self):
        for data in ({'issues': []}, {'Issues': [{'check_id': 'x'}]}, {'Issues': 'x', 'Stats': {}}, []):
            with self.subTest(data=data):
                self.assertIs(_parse(self.KEY, data).format_valid, False)


# ---------------------------------------------------------------------------
# SonarQube
# ---------------------------------------------------------------------------

class SonarQubeParserTest(_SastParserCase, unittest.TestCase):
    KEY = 'SonarQube Scan'
    RESULTS = 'issues'
    API = 'findings-api.json'
    REPORT = 'findings-sonar-report.json'

    def findings(self, data=None):
        return super().findings(data if data is not None else _fixture_json(self.KEY, self.API))

    def test_row_order_does_not_change_the_result(self):
        data = _fixture_json(self.KEY, self.API)
        reordered = json.loads(json.dumps(data))
        reordered['issues'].reverse()
        reordered['hotspots'].reverse()
        reordered['components'].reverse()
        self.assertEqual(_identity(self.findings(data)), _identity(self.findings(reordered)))

    def test_api_export_fields(self):
        f = self.by_uid()['javasecurity:S3649|AYexample0000000000001']
        self.assertEqual(f.severity, 'Critical')
        self.assertEqual(f.file_path, 'src/main/java/demo/UserDao.java')
        self.assertEqual(f.line, 42)
        self.assertEqual(f.title, 'javasecurity:S3649: Change this code to not construct SQL queries '
                                  'directly from user-controlled data.')
        self.assertIn('sonarqube', f.tags)
        self.assertIn('sonar-type:vulnerability', f.tags)
        self.assertNotIn('hotspot', f.tags)

    def test_only_vulnerabilities_and_open_hotspots_are_imported(self):
        self.assertEqual(sorted(self.by_uid()), [
            'java:S2068|AYexample0000000000002',
            'javasecurity:S3649|AYexample0000000000001',
            'python:S2077|AYhotspot000000000001',
        ])

    def test_skipped_issues_are_counted_in_the_diagnostics(self):
        result = _parse(self.KEY, _fixture_json(self.KEY, self.API))
        text = ' '.join(result.diagnostics)
        for expected in ('1 BUG', '1 CODE_SMELL', '1 resolved', '1 reviewed hotspot'):
            self.assertIn(expected, text)

    def test_a_hotspot(self):
        f = self.by_uid()['python:S2077|AYhotspot000000000001']
        self.assertEqual(f.severity, 'High')
        self.assertEqual(f.file_path, 'src/app/views.py')
        self.assertEqual(f.line, 12)
        self.assertIn('hotspot', f.tags)
        self.assertIn('sonar-category:sql-injection', f.tags)

    def test_severity_falls_back_to_the_impacts(self):
        self.assertEqual(self.by_uid()['java:S2068|AYexample0000000000002'].severity, 'Medium')

    def test_severity_table(self):
        table = {'BLOCKER': 'Critical', 'CRITICAL': 'High', 'MAJOR': 'Medium', 'MINOR': 'Low', 'INFO': 'Info',
                 'HIGH': 'High', 'MEDIUM': 'Medium', 'LOW': 'Low', 'blocker': 'Critical'}
        for word, expected in table.items():
            data = _fixture_json(self.KEY, self.API)
            data['issues'] = data['issues'][:1]
            data['hotspots'] = []
            data['issues'][0]['severity'] = word
            with self.subTest(word=word):
                self.assertEqual(self.findings(data)[0].severity, expected)

    def test_unrecognised_severity(self):
        data = _fixture_json(self.KEY, self.API)
        for i in data['issues']:
            i['severity'] = 'SEVERE'
        for h in data['hotspots']:
            h['vulnerabilityProbability'] = 'SEVERE'
        self.assert_unrecognised_severity_reads_as_info_and_warns_once(data, 'SEVERE')

    def test_the_path_comes_from_the_component(self):
        data = _fixture_json(self.KEY, self.API)
        data['components'] = []
        self.assertEqual(self.by_uid(data)['javasecurity:S3649|AYexample0000000000001'].file_path,
                         'src/main/java/demo/UserDao.java')

    def test_without_an_issue_key_the_identity_is_rule_location_and_message(self):
        data = _fixture_json(self.KEY, self.API)
        del data['issues'][0]['key']
        uids = [u for u in self.by_uid(data) if u.startswith('javasecurity:S3649|')]
        self.assertEqual(len(uids), 1)
        rule, component, line, digest = uids[0].split('|')
        self.assertEqual((component, line), ('src/main/java/demo/UserDao.java', '42'))
        self.assertRegex(digest, r'^[0-9a-f]{12}$')
        data['issues'][0]['message'] = 'Another message.'
        self.assertNotIn(uids[0], self.by_uid(data))

    def test_sonar_report_export(self):
        findings = {f.unique_id_from_tool: f for f in
                    self.findings(_fixture_json(self.KEY, self.REPORT))}
        self.assertEqual(sorted(findings), ['javasecurity:S3649|AYexample0000000000001',
                                            'python:S2077|AYhotspot000000000001'])
        vuln = findings['javasecurity:S3649|AYexample0000000000001']
        self.assertEqual(vuln.severity, 'Critical')
        self.assertEqual(vuln.cwe, '89')
        self.assertEqual(vuln.file_path, 'src/main/java/demo/UserDao.java')
        self.assertIn('https://sonar.example.test/project/issues', vuln.refs)
        hotspot = findings['python:S2077|AYhotspot000000000001']
        self.assertIn('hotspot', hotspot.tags)
        self.assertEqual(hotspot.severity, 'High')
        # The rule's htmlDesc is data: its text is kept, its markup is not.
        self.assertIn('Formatted SQL queries can be dangerous.', hotspot.description)
        self.assertNotIn('<b>', hotspot.description)

    def test_completeness(self):
        api = _fixture_json(self.KEY, self.API)
        self.assertIs(_parse(self.KEY, api).scan_complete, True)
        self.assertIs(_parse(self.KEY, _fixture_json(self.KEY, self.REPORT)).scan_complete, True)

        issues_only = dict(api)
        issues_only.pop('hotspots')
        result = _parse(self.KEY, issues_only)
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)
        self.assertTrue(any('hotspots' in d for d in result.diagnostics), result.diagnostics)

        hotspots_only = dict(api)
        hotspots_only.pop('issues')
        self.assertIsNone(_parse(self.KEY, hotspots_only).scan_complete)

        more_pages = dict(api, paging={'pageIndex': 1, 'pageSize': 2, 'total': 6})
        result = _parse(self.KEY, more_pages)
        self.assertIsNone(result.scan_complete)
        self.assertTrue(any('page' in d for d in result.diagnostics), result.diagnostics)

        second_page = dict(api, paging={'pageIndex': 2, 'pageSize': 500, 'total': 6})
        self.assertIsNone(_parse(self.KEY, second_page).scan_complete)

    def test_non_string_keys_are_malformed_not_a_500(self):
        """Organizer's reproduction (delivery 2): an unhashable key raised TypeError."""
        report = _fixture_json(self.KEY, self.REPORT)
        report['issues'][0]['key'] = ['x']
        report['hotspotKeys'] = [{'a': 1}]
        cases = [report]
        for mutate in (lambda d: d['components'][0].__setitem__('key', ['x']),
                       lambda d: d['components'][0].__setitem__('key', {'a': 1}),
                       lambda d: d['issues'][0].__setitem__('key', {'a': 1}),
                       lambda d: d['hotspots'][0].__setitem__('key', ['x'])):
            data = _fixture_json(self.KEY, self.API)
            mutate(data)
            cases.append(data)
        only_hotspot_keys = _fixture_json(self.KEY, self.REPORT)
        only_hotspot_keys['hotspotKeys'] = [['AYhotspot000000000001']]
        cases.append(only_hotspot_keys)
        for data in cases:
            with self.subTest(data=str(data)[:80]):
                result = _parse(self.KEY, data)
                self.assertIs(result.format_valid, False, result.diagnostics)
                self.assertEqual(result.findings, [])

    def test_impacts_that_are_not_a_list_are_no_impacts(self):
        for value in (1, True, 'HIGH', {'severity': 'HIGH'}):
            data = _fixture_json(self.KEY, self.API)
            data['issues'][1]['impacts'] = value
            with self.subTest(value=value):
                # issue 2 has no severity of its own: with no impact it reads as Info, counted.
                self.assertEqual(self.by_uid(data)['java:S2068|AYexample0000000000002'].severity, 'Info')

    def test_a_components_block_that_is_not_a_list_is_ignored(self):
        for value in (1, True, {'a': 1}, None, 'x'):
            data = _fixture_json(self.KEY, self.API)
            data['components'] = value
            with self.subTest(value=value):
                self.assertEqual(len(self.findings(data)), 3)

    def test_other_shapes_are_not_sonarqube(self):
        for data in ({'issues': []},                                            # no paging, no sonar-report
                     {'paging': {'pageIndex': 1, 'pageSize': 1, 'total': 0}},   # no issues/hotspots
                     {'paging': {}, 'issues': [{'message': 'x'}]},              # issue without rule
                     {'results': []},
                     []):
            with self.subTest(data=data):
                self.assertIs(_parse(self.KEY, data).format_valid, False)


class SastCommonTest(unittest.TestCase):

    def test_cwe_number(self):
        from services.parsers.sast_common import cwe_number
        for value, expected in ((89, '89'), ('89', '89'), ('CWE-89', '89'), ('CWE-89: SQL Injection', '89'),
                                ('cwe-079', '79'), ('0', ''), (-1, ''), ('', ''), (None, ''), ('n/a', ''),
                                (True, '')):
            with self.subTest(value=value):
                self.assertEqual(cwe_number(value), expected)

    def test_owasp_tags_keep_only_known_editions(self):
        from services.parsers.sast_common import owasp_tags
        self.assertEqual(owasp_tags(['A01:2017 - Injection', 'A03:2021 - Injection', 'A03:2021 - Injection',
                                     'OWASP-A05:2025', 'nonsense']),
                         ['OWASP-A03:2021', 'OWASP-A05:2025'])

    def test_source_path(self):
        from services.parsers.sast_common import source_path
        self.assertEqual(source_path('./app/x.py'), 'app/x.py')
        self.assertEqual(source_path('/workspace/src/app/x.py'), 'app/x.py')
        self.assertEqual(source_path('/builds/g/p/app/x.py'), '/builds/g/p/app/x.py')


if __name__ == '__main__':
    unittest.main()
