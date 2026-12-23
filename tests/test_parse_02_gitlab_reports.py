"""PARSE-02 — GitLab security reports: one schema family, five scan types.

`gl-sast-report.json`, `gl-dependency-scanning-report.json`,
`gl-container-scanning-report.json`, `gl-secret-detection-report.json` and
`gl-dast-report.json` share one schema (`version`, `vulnerabilities[]`,
`identifiers[]`, `location`, `scan`). One parser class reads them, set to the
report type its scan_type names; a report of another type is refused rather
than read as this one. Schema 15 dropped `message`, `cve`, `category`,
`confidence` and `scanner`; 14 still has them, and both are read.
"""
import copy
import io
import json
import logging
import os
import sys
import unittest
from dataclasses import asdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'parsers')
SEVERITIES = {'Critical', 'High', 'Medium', 'Low', 'Info'}

SAST = 'GitLab SAST Report'
DEPENDENCY = 'GitLab Dependency Scanning Report'
CONTAINER = 'GitLab Container Scan'
SECRET = 'GitLab Secret Detection Report'
DAST = 'GitLab DAST Report'
KEYS = (SAST, DEPENDENCY, CONTAINER, SECRET, DAST)


def _raw(key, name):
    with open(os.path.join(FIXTURES, key, name), 'rb') as fh:
        return fh.read()


def _json(key, name='findings.json'):
    return json.loads(_raw(key, name))


def _file(payload):
    if isinstance(payload, (dict, list)):
        payload = json.dumps(payload)
    if isinstance(payload, str):
        payload = payload.encode()
    return io.BytesIO(payload)


def _parser(key):
    from services.parsers import _predefined_parsers
    return _predefined_parsers()[key]


def _parse(key, payload):
    return _parser(key).parse(_file(payload), 'gl-report.json')


def _report(key, payload):
    return _parser(key).parse_report(_file(payload), 'gl-report.json')


def _summary(findings):
    return {f.unique_id_from_tool: (f.severity, f.title, f.cve, f.cwe, f.file_path, f.line,
                                     f.component_name, f.component_version, f.mitigation)
            for f in findings}


class GitLabFamilyContractTest(unittest.TestCase):
    """What every one of the five keys must do."""

    def test_contract_over_each_findings_fixture(self):
        for key in KEYS:
            with self.subTest(key=key):
                findings = _parse(key, _raw(key, 'findings.json'))
                self.assertTrue(findings)
                uids = [f.unique_id_from_tool for f in findings]
                self.assertTrue(all(uids))
                self.assertEqual(len(uids), len(set(uids)))
                for f in findings:
                    self.assertIn(f.severity, SEVERITIES)
                    self.assertTrue(f.cve == '' or f.cve.startswith('CVE-'), f.cve)
                    self.assertTrue(f.cwe == '' or f.cwe.isdigit(), f.cwe)
                    self.assertTrue(f.title)

    def test_empty_success_report_is_a_finished_clean_run(self):
        """Unlike Gitleaks' bare `[]`, the envelope says the run finished."""
        for key in KEYS:
            with self.subTest(key=key):
                result = _report(key, _raw(key, 'empty.json'))
                self.assertIs(result.format_valid, True)
                self.assertIs(result.scan_complete, True)
                self.assertEqual(result.findings, [])
                self.assertTrue(result.may_close_old)

    def test_failed_run_is_incomplete(self):
        for key in KEYS:
            with self.subTest(key=key):
                data = _json(key)
                data['scan']['status'] = 'failure'
                data['scan']['messages'] = [{'level': 'fatal', 'value': 'analyzer crashed'}]
                result = _report(key, data)
                self.assertIs(result.format_valid, True)
                self.assertIs(result.scan_complete, False)
                self.assertFalse(result.may_close_old)
                self.assertIn('analyzer crashed', ' '.join(result.diagnostics))

    def test_report_without_scan_object_cannot_prove_a_finished_run(self):
        """Schemas before 15 made `scan` optional; findings are read, nothing is closed."""
        for key in KEYS:
            with self.subTest(key=key):
                data = _json(key)
                del data['scan']
                result = _report(key, data)
                self.assertIs(result.format_valid, True)
                self.assertIsNone(result.scan_complete)
                self.assertTrue(result.findings)

    def test_a_report_of_another_type_is_refused_and_named(self):
        from services.parsers import ParseError
        sast = _json(SAST)
        for key in (DEPENDENCY, CONTAINER, SECRET, DAST):
            with self.subTest(key=key):
                with self.assertRaises(ParseError):
                    _parse(key, sast)
                result = _report(key, sast)
                self.assertIs(result.format_valid, False)
                self.assertIn(SAST, ' '.join(result.diagnostics))

    def test_old_report_type_is_checked_by_category(self):
        data = _json(SAST, 'findings-v14.json')
        del data['scan']
        self.assertIs(_report(SAST, data).format_valid, True)
        self.assertIs(_report(DAST, data).format_valid, False)

    def test_malformed_input_raises_parse_error(self):
        from services.parsers import ParseError
        broken_vuln = _json(SAST)
        broken_vuln['vulnerabilities'][0]['identifiers'] = []
        for payload in (b'', b'  ', b'{"version": "15.0.7", "vulner', b'nope', b'[]', b'{}',
                        {'version': '15.0.7', 'vulnerabilities': {}},
                        {'version': '15.0.7', 'vulnerabilities': ['x']},
                        {'SchemaVersion': 2, 'Results': []},
                        broken_vuln):
            for key in KEYS:
                with self.subTest(key=key, payload=str(payload)[:40]):
                    with self.assertRaises(ParseError):
                        _parse(key, payload)
                    self.assertIs(_report(key, payload).format_valid, False)

    def test_severity_table_and_unrecognised_word(self):
        data = _json(SAST)
        data['vulnerabilities'][0]['severity'] = 'Severe'
        data['vulnerabilities'][1]['severity'] = 'severe'
        with self.assertLogs('services.parsers', level='WARNING') as logs:
            findings = _parse(SAST, data)
        severities = sorted(f.severity for f in findings)
        # two unrecognised words + "Unknown" read as Info; Medium kept
        self.assertEqual(severities, ['Info', 'Info', 'Info', 'Medium'])
        warnings = [r for r in logs.records if r.levelno == logging.WARNING]
        self.assertEqual(len(warnings), 1)
        self.assertIn("'severe': 2", warnings[0].getMessage())

    def test_known_words_log_nothing(self):
        for key in KEYS:
            with self.subTest(key=key):
                with self.assertNoLogs(logging.getLogger('services.parsers'), level='WARNING'):
                    _parse(key, _raw(key, 'findings.json'))

    def test_row_order_does_not_change_the_result(self):
        for key in KEYS:
            with self.subTest(key=key):
                data = _json(key)
                reordered = copy.deepcopy(data)
                reordered['vulnerabilities'].reverse()
                self.assertEqual(_summary(_parse(key, data)), _summary(_parse(key, reordered)))

    def test_the_scanner_supplied_id_is_not_the_identity(self):
        """`vulnerabilities[].id` is only recommended to be a UUID; a generator that
        makes a fresh one per run would otherwise re-create every finding."""
        for key in KEYS:
            with self.subTest(key=key):
                data = _json(key)
                fresh = copy.deepcopy(data)
                for i, vuln in enumerate(fresh['vulnerabilities']):
                    vuln['id'] = f'ffffffff-0000-4000-8000-{i:012d}'
                self.assertEqual(set(_summary(_parse(key, data))), set(_summary(_parse(key, fresh))))

    def test_one_parser_class_serves_all_five_keys(self):
        from services.parsers.gitlab import GitLabSecurityReportParser
        types = {}
        for key in KEYS:
            parser = _parser(key)
            self.assertIsInstance(parser, GitLabSecurityReportParser)
            types[key] = parser.report_type
        self.assertEqual(types, {SAST: 'sast', DEPENDENCY: 'dependency_scanning',
                                 CONTAINER: 'container_scanning', SECRET: 'secret_detection', DAST: 'dast'})


class GitLabSastTest(unittest.TestCase):

    def findings(self, name='findings.json'):
        return _parse(SAST, _raw(SAST, name))

    def test_fields(self):
        findings = self.findings()
        self.assertEqual(len(findings), 4)
        db = [f for f in findings if f.file_path == 'app/db.py'][0]
        self.assertEqual(db.severity, 'High')
        self.assertEqual(db.cwe, '89')
        self.assertEqual(db.line, 42)
        self.assertEqual(db.cve, '')
        self.assertIn('SQL', db.title)
        self.assertIn('bandit.B608', db.unique_id_from_tool)
        self.assertIn('sast', db.tags)
        crypto = [f for f in findings if f.file_path == 'app/crypto.py'][0]
        self.assertEqual(crypto.cwe, '327')
        self.assertIn('https://owasp.org/Top10/A02_2021-Cryptographic_Failures/', crypto.refs)
        unrated = [f for f in findings if f.file_path == 'app/views.py'][0]
        self.assertEqual(unrated.severity, 'Info')
        self.assertEqual(unrated.cwe, '')

    def test_same_rule_in_two_files_is_two_findings(self):
        b608 = [f for f in self.findings() if 'bandit.B608' in f.unique_id_from_tool]
        self.assertEqual(len(b608), 2)
        self.assertEqual(len({f.unique_id_from_tool for f in b608}), 2)

    def test_schema_14_is_read(self):
        [f] = self.findings('findings-v14.json')
        self.assertEqual(f.title, 'Use of hard-coded password', 'v14 names it in `message`')
        self.assertEqual(f.severity, 'Low')
        self.assertEqual(f.cwe, '259')
        self.assertEqual(f.cve, '', 'the v14 `cve` field is a compare key, not a CVE')
        self.assertEqual(f.file_path, 'app/settings.py')
        self.assertEqual(f.line, 21)


class GitLabDependencyScanningTest(unittest.TestCase):

    def findings(self):
        return _parse(DEPENDENCY, _raw(DEPENDENCY, 'findings.json'))

    def _by(self, package, predicate=lambda f: True):
        matches = [f for f in self.findings() if f.component_name == package and predicate(f)]
        self.assertEqual(len(matches), 1)
        return matches[0]

    def test_fields(self):
        f = self._by('lodash', lambda f: f.cve)
        self.assertEqual(f.cve, 'CVE-2021-23337')
        self.assertEqual(f.severity, 'High')
        self.assertEqual(f.component_version, '4.17.20')
        self.assertEqual(f.file_path, 'package-lock.json')
        self.assertEqual(f.ecosystem, 'npm')
        self.assertEqual(f.mitigation, 'Upgrade to version 4.17.21 or above.')
        self.assertEqual(f.cwe, '', 'SCA CWE stays on the CVE record (OWASP-06)')
        self.assertIn('https://nvd.nist.gov/vuln/detail/CVE-2021-23337', f.refs)
        self.assertIn('sca', f.tags)
        self.assertIn('ecosystem:npm', f.tags)

    def test_ghsa_only_advisory_is_its_own_finding_and_not_a_cve(self):
        lodash = [f for f in self.findings() if f.component_name == 'lodash']
        self.assertEqual(len(lodash), 2)
        ghsa_only = [f for f in lodash if not f.cve][0]
        self.assertEqual(ghsa_only.severity, 'Medium')
        self.assertIn('GHSA-p6mc-m468-83gw', ghsa_only.description)

    def test_maven_group_and_artifact(self):
        f = self._by('org.apache.logging.log4j:log4j-core')
        self.assertEqual(f.purl_namespace, 'org.apache.logging.log4j')
        self.assertEqual(f.ecosystem, 'maven')
        self.assertEqual(f.severity, 'Critical')
        self.assertEqual(f.file_path, 'services/api/pom.xml')

    def test_unknown_severity_and_no_solution(self):
        f = self._by('django')
        self.assertEqual(f.severity, 'Info')
        self.assertEqual(f.ecosystem, 'pypi')
        self.assertEqual(f.mitigation, '', 'no solution means no fix; No-Fix Auto-RA reads it so')

    def test_version_is_part_of_the_identity(self):
        """A lockfile can hold one package at several versions."""
        data = _json(DEPENDENCY)
        bumped = copy.deepcopy(data)
        bumped['vulnerabilities'][0]['location']['dependency']['version'] = '4.17.19'
        before = _summary(_parse(DEPENDENCY, data))
        after = _summary(_parse(DEPENDENCY, bumped))
        self.assertEqual(len(set(before) ^ set(after)), 2)


class GitLabContainerScanTest(unittest.TestCase):

    def findings(self, name='findings.json'):
        return _parse(CONTAINER, _raw(CONTAINER, name))

    def test_fields(self):
        findings = self.findings()
        libc = [f for f in findings if f.component_name == 'libc6'][0]
        self.assertEqual(libc.cve, 'CVE-2023-4911')
        self.assertEqual(libc.severity, 'High')
        self.assertEqual(libc.component_version, '2.36-9+deb12u1')
        self.assertIn('2.36-9+deb12u3', libc.mitigation)
        self.assertIn('registry.example.com/team/app', libc.file_path)
        self.assertIn('os-package', libc.tags)
        self.assertEqual(libc.cwe, '')
        apt = [f for f in findings if f.component_name == 'apt'][0]
        self.assertEqual(apt.severity, 'Info')
        self.assertEqual(apt.mitigation, '')

    def test_image_tag_and_package_version_are_not_in_the_identity(self):
        """Every build pushes a new tag, and a base-image bump that keeps the CVE
        is the same finding (as Trivy)."""
        data = _json(CONTAINER)
        rebuilt = copy.deepcopy(data)
        for vuln in rebuilt['vulnerabilities']:
            vuln['location']['image'] = 'registry.example.com/team/app:9e8d7c6'
            vuln['location']['operating_system'] = 'debian 12.2'
        rebuilt['vulnerabilities'][0]['location']['dependency']['version'] = '2.36-9+deb12u2'
        self.assertEqual(set(_summary(_parse(CONTAINER, data))), set(_summary(_parse(CONTAINER, rebuilt))))

    def test_another_image_is_another_finding(self):
        data = _json(CONTAINER)
        other = copy.deepcopy(data)
        for vuln in other['vulnerabilities']:
            vuln['location']['image'] = 'registry.example.com/team/worker:4f1c2d9'
        self.assertFalse(set(_summary(_parse(CONTAINER, data))) & set(_summary(_parse(CONTAINER, other))))

    def test_same_package_at_two_versions_is_one_finding_that_names_both(self):
        """Without a version in the identity the two rows are one finding; it takes
        the higher severity and says which versions it covers, rather than
        silently keeping one of them."""
        lodash = [f for f in self.findings() if f.component_name == 'lodash']
        self.assertEqual(len(lodash), 1)
        self.assertEqual(lodash[0].severity, 'High')
        self.assertIn('4.17.15', lodash[0].description)
        self.assertIn('4.17.11', lodash[0].description)

    def test_schema_14_with_digest_reference(self):
        [f] = self.findings('findings-v14.json')
        self.assertEqual(f.title, 'CVE-2022-37434 in zlib1g')
        self.assertEqual(f.severity, 'Critical')
        self.assertEqual(f.cve, 'CVE-2022-37434')
        self.assertNotIn('sha256', f.unique_id_from_tool)
        self.assertIn('registry.example.com/team/worker', f.unique_id_from_tool)


class GitLabSecretDetectionTest(unittest.TestCase):
    RAW_SECRETS = ('AKIAIOSFODNN7EXAMPLE', 'AKIAI44QH8DHBEXAMPLE', 'ExamplePassw0rd')

    def findings(self):
        return _parse(SECRET, _raw(SECRET, 'findings.json'))

    def test_fields(self):
        findings = self.findings()
        self.assertEqual(len(findings), 3)
        aws = sorted((f for f in findings if 'AWS' in f.title), key=lambda f: f.file_path)
        self.assertEqual([(f.file_path, f.line) for f in aws],
                         [('config/settings.py', 12), ('deploy/terraform.tfvars', 3)])
        self.assertEqual({f.severity for f in aws}, {'Critical'})
        self.assertNotEqual(aws[0].unique_id_from_tool, aws[1].unique_id_from_tool)
        url = [f for f in findings if f.file_path == '.env.example'][0]
        self.assertEqual(url.severity, 'High')
        self.assertEqual(url.cwe, '798')
        for f in findings:
            self.assertIn('secret', f.tags)

    def test_the_secret_itself_is_never_stored(self):
        """`raw_source_code_extract` is the unredacted match (schema: "unsanitized")."""
        for f in self.findings():
            stored = json.dumps(asdict(f), default=str)
            for secret in self.RAW_SECRETS:
                self.assertNotIn(secret, stored)


class GitLabDastTest(unittest.TestCase):

    def findings(self):
        return _parse(DAST, _raw(DAST, 'findings.json'))

    def test_fields(self):
        findings = self.findings()
        self.assertEqual(len(findings), 3)
        get = [f for f in findings if f.endpoint_method == 'GET' and f.endpoint_param == 'q'][0]
        self.assertEqual(get.file_path, 'https://app.example.com:8443/search')
        self.assertEqual(get.severity, 'High')
        self.assertEqual(get.cwe, '79')
        self.assertIn('Encode output', get.mitigation)
        self.assertIn('https://owasp.org/www-community/attacks/xss/', get.refs)
        self.assertEqual(get.dast_evidence.get('evidence'), '<script>alert(1)</script>')
        self.assertEqual(get.dast_evidence.get('method'), 'GET')
        self.assertIn('dast', get.tags)
        root = [f for f in findings if f.file_path == 'https://app.example.com:8443/'][0]
        self.assertEqual(root.severity, 'Info')
        self.assertEqual(root.endpoint_param, '')

    def test_method_is_part_of_the_identity(self):
        xss = [f for f in self.findings() if f.cwe == '79']
        self.assertEqual({f.endpoint_method for f in xss}, {'GET', 'POST'})
        self.assertEqual(len({f.unique_id_from_tool for f in xss}), 2)

    def test_host_case_does_not_split_the_identity(self):
        data = _json(DAST)
        upper = copy.deepcopy(data)
        for vuln in upper['vulnerabilities']:
            vuln['location']['hostname'] = 'https://APP.example.com:8443'
        self.assertEqual(set(_summary(_parse(DAST, data))), set(_summary(_parse(DAST, upper))))



class GitLabDelivery2Test(unittest.TestCase):

    def test_several_cve_identifiers_leave_cve_empty(self):
        """ADV-12's rule: only exactly one CVE is a CVE; the others stay listed."""
        data = _json(DEPENDENCY)
        data['vulnerabilities'][0]['identifiers'].append(
            {'type': 'cve', 'name': 'CVE-2021-99999', 'value': 'CVE-2021-99999'})
        f = [x for x in _parse(DEPENDENCY, data) if 'CVE-2021-23337' in x.description][0]
        self.assertEqual(f.cve, '')
        self.assertIn('CVE-2021-99999', f.description)

    def test_wrong_types_are_read_or_refused_never_a_500(self):
        from services.parsers import ParseError
        mutations = [
            (SAST, ('vulnerabilities', 0, 'links')),
            (SAST, ('scan', 'messages')),
            (SAST, ('scan',)),
            (SAST, ('vulnerabilities', 0, 'location', 'start_line')),
            (DAST, ('vulnerabilities', 0, 'evidence')),
            (DAST, ('vulnerabilities', 0, 'evidence', 'response')),
            (DAST, ('vulnerabilities', 0, 'location')),
            (DEPENDENCY, ('vulnerabilities', 0, 'location', 'dependency')),
            (CONTAINER, ('vulnerabilities', 0, 'location', 'image')),
            (SECRET, ('vulnerabilities', 0, 'raw_source_code_extract')),
        ]
        for key, path in mutations:
            for value in (5, 'text', {'k': 'v'}, [1, 'x']):
                with self.subTest(key=key, path=path, value=value):
                    data = _json(key)
                    target = data
                    for step in path[:-1]:
                        target = target[step]
                    target[path[-1]] = value
                    try:
                        _report(key, data)
                    except ParseError:
                        pass


if __name__ == '__main__':
    unittest.main()
