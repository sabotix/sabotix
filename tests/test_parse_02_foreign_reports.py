"""PARSE-02 (delivery 2) — Dependency-Check and Snyk no longer read another tool's report as a clean scan.

Both are "close the wrong stream" bugs, found when the PARSE-02 fixtures went
through the contract's foreign-report rule:

* Dependency-Check took any JSON object with a non-empty `dependencies` array
  for a complete scan. pip-audit writes exactly that, so a pip-audit file
  uploaded as `Dependency Check Scan` parsed to nothing and closed every open
  finding in the stream.
* Snyk took any object with a `vulnerabilities` key for Snyk. A GitLab security
  report crashed parse() on its `identifiers` list (a 500), and a clean GitLab
  report read as a complete clean Snyk scan, closing the stream.

Only `describe_report` changes; parsing, severity and identity stay as they were.
"""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'parsers')
GITLAB_KEYS = ('GitLab SAST Report', 'GitLab Dependency Scanning Report', 'GitLab Container Scan',
               'GitLab Secret Detection Report', 'GitLab DAST Report')


def _raw(key, name):
    with open(os.path.join(FIXTURES, key, name), 'rb') as fh:
        return fh.read()


def _report(parser, payload):
    if isinstance(payload, (dict, list)):
        payload = json.dumps(payload).encode()
    return parser.parse_report(io.BytesIO(payload), 'report.json')


class DependencyCheckForeignReportTest(unittest.TestCase):

    def parser(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        return DependencyCheckParser()

    def test_pip_audit_output_is_not_a_dependency_check_report(self):
        for name in ('findings.json', 'empty.json'):
            with self.subTest(fixture=name):
                result = _report(self.parser(), _raw('pip-audit Scan', name))
                self.assertIs(result.format_valid, False)
                self.assertFalse(result.may_close_old)
                self.assertIn('Dependency-Check markers', ' '.join(result.diagnostics))

    def test_a_report_with_dependency_check_markers_is_complete(self):
        """A dependency entry without fileName is still Dependency-Check's when the
        report header says so."""
        for marker in ('reportSchema', 'scanInfo', 'projectInfo'):
            with self.subTest(marker=marker):
                data = {marker: {}, 'dependencies': [{'filePath': '/x/a.jar', 'vulnerabilities': []}]}
                result = _report(self.parser(), data)
                self.assertIs(result.format_valid, True)
                self.assertIs(result.scan_complete, True)

    def test_dependencies_that_name_their_file_are_complete_without_a_header(self):
        data = {'dependencies': [{'fileName': 'left-pad-1.0.0.tgz', 'vulnerabilities': []}]}
        result = _report(self.parser(), data)
        self.assertIs(result.format_valid, True)
        self.assertIs(result.scan_complete, True)

    def test_empty_dependencies_keep_their_answer(self):
        result = _report(self.parser(), {'dependencies': []})
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)

    def test_own_fixtures_are_unchanged(self):
        # Reports only: a folder also holds notes (*.md) and golden summaries
        # (*.expected.json, PARSE-04), which are not Dependency-Check reports.
        from tests.parser_fixtures import fixture_files
        for name in fixture_files('Dependency Check Scan'):
            with self.subTest(fixture=name):
                result = _report(self.parser(), _raw('Dependency Check Scan', name))
                self.assertIs(result.format_valid, True)
                self.assertIsNot(result.scan_complete, False)


class SnykForeignReportTest(unittest.TestCase):

    def parser(self):
        from services.parsers.snyk import SnykParser
        return SnykParser()

    def test_a_gitlab_report_is_not_snyk_and_is_not_a_500(self):
        for key in GITLAB_KEYS:
            with self.subTest(key=key):
                result = _report(self.parser(), _raw(key, 'findings.json'))
                self.assertIs(result.format_valid, False)
                self.assertEqual(result.findings, [])

    def test_a_clean_gitlab_report_never_reads_as_a_clean_snyk_scan(self):
        """The contract feeds only findings fixtures to other parsers; this is the
        clean-report half, pinned here."""
        for key in GITLAB_KEYS:
            with self.subTest(key=key):
                result = _report(self.parser(), _raw(key, 'empty.json'))
                self.assertFalse(result.may_close_old, result.diagnostics)

    def test_a_clean_cyclonedx_bom_never_reads_as_a_clean_snyk_scan(self):
        """Same cause as the GitLab case: a BOM's `vulnerabilities` array is not Snyk's."""
        result = _report(self.parser(), _raw('CycloneDX SBOM', 'empty.json'))
        self.assertFalse(result.may_close_old, result.diagnostics)

    def test_vulnerabilities_without_project_metadata_cannot_close(self):
        for data in ({'vulnerabilities': []},
                     [{'vulnerabilities': []}, {'vulnerabilities': [], 'ok': True}]):
            with self.subTest(data=data):
                result = _report(self.parser(), data)
                self.assertIs(result.format_valid, True)
                self.assertIsNone(result.scan_complete)
                self.assertIn('project metadata', ' '.join(result.diagnostics))

    def test_snyk_output_with_project_metadata_is_complete(self):
        for data in ({'ok': True, 'vulnerabilities': []},
                     {'projectName': 'app', 'vulnerabilities': []},
                     {'packageManager': 'npm', 'vulnerabilities': []},
                     [{'ok': True, 'vulnerabilities': []}, {'projectName': 'b', 'vulnerabilities': []}]):
            with self.subTest(data=data):
                result = _report(self.parser(), data)
                self.assertIs(result.format_valid, True)
                self.assertIs(result.scan_complete, True)

    def test_own_fixtures_are_unchanged(self):
        for name in ('findings.json', 'empty.json'):
            with self.subTest(fixture=name):
                result = _report(self.parser(), _raw('Snyk Scan', name))
                self.assertIs(result.format_valid, True)
                self.assertIs(result.scan_complete, True)


if __name__ == '__main__':
    unittest.main()
