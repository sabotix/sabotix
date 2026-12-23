"""PARSE-01 delivery 2 — contract violations fixed in two parsers that predate it.

* Trivy: a JSON array Trivy cannot have written (items that are not objects, or
  objects with none of Trivy's keys) raised AttributeError in `parse()`, which
  the import answers with a 500. It is now `format_valid=False` (422). The two
  legacy array forms Trivy did write — a list of results, a list of
  vulnerabilities — parse instead of crashing. The object forms are untouched.
* Trufflehog: no `describe_report`, and any JSON object became an
  "Exposed Secret: Secret" finding. Only Trufflehog-shaped lines are read now;
  a report with none is `format_valid=False`. It still never closes.
* OSV: any object with a `results` list whose entries lack `packages` read as a
  complete OSV scan with no findings, so a Semgrep JSON or Bandit report
  uploaded as OSV could close the whole OSV stream. Each entry must now carry a
  `source` object or a `packages` list (delivery 2). An empty `results` list next
  to Semgrep's or Bandit's own top-level keys is refused too (delivery 3).
* CycloneDX: a report without `bomFormat` read as a complete BOM, so a clean Snyk
  report uploaded as CycloneDX could close the stream. Without `bomFormat` it is
  now "cannot tell"; with another `bomFormat` it is not CycloneDX (delivery 3).
"""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import parser_fixtures as fx
from services.parsers import ParseError
from services.parsers.secrets import TrufflehogParser
from services.parsers.cyclonedx import CycloneDXParser
from services.parsers.osv import OSVParser
from services.parsers.trivy import TrivyParser


def _report(parser, payload):
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return parser.parse_report(io.BytesIO(raw), 'report.json')


LEGACY_VULN = {"VulnerabilityID": "CVE-2019-10744", "PkgName": "lodash", "InstalledVersion": "4.17.4",
               "FixedVersion": "4.17.12", "Severity": "CRITICAL", "Title": "lodash: prototype pollution"}


class TrivyArrayTest(unittest.TestCase):

    def test_arrays_trivy_cannot_have_written_are_rejected(self):
        for payload in ([1, 2, 3], ['CVE-2019-10744'], [None], [[]],
                        [{"RuleID": "aws-access-token", "File": "a.py", "Secret": "x"}],   # Gitleaks
                        [{"unrelated": True}],
                        [LEGACY_VULN, {"unrelated": True}]):
            with self.subTest(payload=payload):
                result = _report(TrivyParser(), payload)
                self.assertIs(result.format_valid, False, result.diagnostics)
                self.assertEqual(result.findings, [])

    def test_a_legacy_list_of_vulnerabilities_parses(self):
        result = _report(TrivyParser(), [LEGACY_VULN])
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)
        self.assertEqual([(f.cve, f.component_name, f.severity) for f in result.findings],
                         [('CVE-2019-10744', 'lodash', 'Critical')])

    def test_a_legacy_list_of_results_parses(self):
        """Trivy before SchemaVersion 2 wrote a bare list of per-target results."""
        payload = [{"Target": "app/package-lock.json", "Type": "npm", "Vulnerabilities": [LEGACY_VULN]},
                   {"Target": "requirements.txt", "Type": "pip", "Vulnerabilities": None}]
        result = _report(TrivyParser(), payload)
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)
        self.assertEqual(len(result.findings), 1)
        self.assertIn('app/package-lock.json', result.findings[0].unique_id_from_tool)

    def test_an_empty_array_is_still_accepted_and_never_closes(self):
        result = _report(TrivyParser(), [])
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)
        self.assertEqual(result.findings, [])

    def test_parse_raises_parse_error_on_what_is_not_trivy(self):
        for payload in (b'[1, 2]', b'42', b'"text"'):
            with self.subTest(payload=payload):
                with self.assertRaises(ParseError):
                    TrivyParser().parse(io.BytesIO(payload), 'report.json')


class TrufflehogTest(unittest.TestCase):
    KEY = 'Trufflehog Scan'

    def test_its_own_report_is_valid_and_never_complete(self):
        result = fx.parse_fixture(self.KEY, 'findings.jsonl')
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)
        self.assertFalse(result.may_close_old)
        self.assertEqual(len(result.findings), 2)

    def test_empty_output_is_a_clean_run_that_cannot_close(self):
        for payload in (b'', b'\n  \n'):
            with self.subTest(payload=payload):
                result = _report(TrufflehogParser(), payload)
                self.assertIs(result.format_valid, True)
                self.assertIsNone(result.scan_complete)
                self.assertEqual(result.findings, [])

    def test_a_report_with_no_trufflehog_line_is_rejected(self):
        for payload in (b'{"unrelated": true}\n', b'[1, 2, 3]', b'42\n', b'not json\n',
                        b'{"RuleID": "x", "File": "a.py"}\n', fx.read_fixture('Gitleaks Scan', 'findings.json')):
            with self.subTest(payload=payload[:40]):
                result = _report(TrufflehogParser(), payload)
                self.assertIs(result.format_valid, False, result.diagnostics)
                self.assertEqual(result.findings, [])

    def test_other_lines_are_counted_and_not_turned_into_findings(self):
        payload = fx.read_fixture(self.KEY, 'findings.jsonl') + b'{"unrelated": true}\nnot json\n'
        result = _report(TrufflehogParser(), payload)
        self.assertIs(result.format_valid, True)
        self.assertEqual(len(result.findings), 2)
        self.assertTrue(any('2 line' in d for d in result.diagnostics), result.diagnostics)
        self.assertNotIn('Exposed Secret: Secret', [f.title for f in result.findings])


class OsvResultsTest(unittest.TestCase):

    def test_results_that_are_not_osv_sources_are_rejected(self):
        # Their empty reports ({"results": [], ...}) are still accepted: OSV-Scanner's
        # own clean run is {"results": []}, and telling the two apart is an open
        # decision (KNOWN_VIOLATIONS, OSV foreign_report).
        for key in ('Semgrep JSON Report', 'Bandit Scan'):
            for name in fx.fixture_files(key):
                if fx.is_empty_fixture(name):
                    continue
                with self.subTest(report=f'{key}/{name}'):
                    result = OSVParser().parse_report(fx.open_fixture(key, name), name)
                    self.assertIs(result.format_valid, False, result.diagnostics)
        for payload in ({'results': [{}]}, {'results': [{'check_id': 'x'}]},
                        {'results': [{'source': 'x'}]}, {'results': [{'packages': {}}]}):
            with self.subTest(payload=payload):
                self.assertIs(_report(OSVParser(), payload).format_valid, False)

    def test_osv_shapes_stay_valid(self):
        for payload in ({'results': []},
                        {'results': [{'source': {'path': 'go.mod', 'type': 'lockfile'}}]},
                        {'results': [{'packages': []}]},
                        {'results': [{'source': {'path': 'go.mod'}, 'packages': []}]}):
            with self.subTest(payload=payload):
                result = _report(OSVParser(), payload)
                self.assertIs(result.format_valid, True, result.diagnostics)
                self.assertIs(result.scan_complete, True)


    def test_a_clean_report_of_another_built_in_tool_is_not_a_clean_osv_scan(self):
        for key in ('Semgrep JSON Report', 'Bandit Scan'):
            with self.subTest(key=key):
                result = OSVParser().parse_report(fx.open_fixture(key, 'empty.json'), 'empty.json')
                self.assertIs(result.format_valid, False, result.diagnostics)
        for payload in ({'results': [], 'paths': {'scanned': []}},
                        {'results': [], 'errors': [], 'version': '1.95.0'},
                        {'results': [], 'metrics': {'_totals': {}}},
                        {'results': [], 'generated_at': '2026-09-01T10:00:00Z'}):
            with self.subTest(payload=payload):
                self.assertIs(_report(OSVParser(), payload).format_valid, False)

    def test_an_empty_osv_report_is_still_a_complete_clean_scan(self):
        for payload in ({'results': []},
                        {'results': [], 'experimental_config': {'licenses': {'summary': False}}},
                        {'results': [], 'version': '1.9.2'}):   # a version alone is not Semgrep's
            with self.subTest(payload=payload):
                result = _report(OSVParser(), payload)
                self.assertIs(result.format_valid, True, result.diagnostics)
                self.assertIs(result.scan_complete, True)


class CycloneDxBomFormatTest(unittest.TestCase):

    def test_without_bom_format_a_report_is_not_complete(self):
        for payload in ({'vulnerabilities': []},
                        {'components': [], 'vulnerabilities': []},
                        json.loads(fx.read_fixture('Snyk Scan', 'empty.json'))):
            with self.subTest(payload=str(payload)[:60]):
                result = _report(CycloneDXParser(), payload)
                self.assertIs(result.format_valid, True, result.diagnostics)
                self.assertIsNone(result.scan_complete)
                self.assertFalse(result.may_close_old)

    def test_another_bom_format_is_not_cyclonedx(self):
        for value in ('SPDX', 'spdx', '', 1, None, ['CycloneDX'], {'a': 1}):
            with self.subTest(value=value):
                result = _report(CycloneDXParser(), {'bomFormat': value, 'components': [], 'vulnerabilities': []})
                self.assertIs(result.format_valid, False, result.diagnostics)

    def test_a_real_bom_is_unchanged(self):
        for payload in ({'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'vulnerabilities': []},
                        {'bomFormat': 'cyclonedx', 'specVersion': '1.4', 'components': [], 'vulnerabilities': []}):
            with self.subTest(payload=payload):
                result = _report(CycloneDXParser(), payload)
                self.assertIs(result.format_valid, True)
                self.assertIs(result.scan_complete, True)


if __name__ == '__main__':
    unittest.main()
