"""PARSE-03 — web DAST parsers: Nuclei (`Nuclei Scan`) and Burp Suite XML (`Burp Scan`).

A DAST finding's identity is the tool's own id plus where it was observed:
scheme, host and port, plus path. The same issue on two hosts is two findings.
Neither format can prove a whole scan finished, so neither ever closes old
findings (organizer decision, 2026-09-29). Pure Python: no database.
"""
import io
import json
import os
import re
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import parser_fixtures as fx
from services.parsers import ParseError, _predefined_parsers
from services.parsers.base import CLASS_VULNERABILITY, scan_class_from_tags

NUCLEI = 'Nuclei Scan'
BURP = 'Burp Scan'
FIXTURES = fx.FIXTURE_ROOT


def _parse(key, payload, filename='report'):
    if isinstance(payload, str):
        payload = payload.encode()
    return _predefined_parsers()[key].parse_report(io.BytesIO(payload), filename)


def _by_uid(findings):
    return {f.unique_id_from_tool: f for f in findings}


def _summary(findings):
    return {f.unique_id_from_tool: (f.severity, f.title, f.file_path, f.cve, f.cwe) for f in findings}


def _classify(finding, scan_type):
    from services.findings_service import FindingsService
    return FindingsService._determine_auto_classification_values(
        test_type=scan_type, description=finding.description, file_path=finding.file_path,
        component_name=finding.component_name, tags=finding.tags)


def _nuclei_lines():
    return [json.loads(line) for line in fx.read_fixture(NUCLEI, 'findings.jsonl').decode().splitlines() if line]


class NucleiMappingTests(unittest.TestCase):
    def setUp(self):
        self.result = fx.parse_fixture(NUCLEI, 'findings.jsonl')
        self.findings = _by_uid(self.result.findings)

    def test_identities(self):
        self.assertEqual(sorted(self.findings), [
            'CVE-2021-44228||https://api.example.com/api/search',
            'CVE-2021-44228||https://shop.example.com/api/search',
            'exposed-gitlab-runner-token||https://shop.example.com/.gitlab-ci.yml',
            'missing-hsts||https://shop.example.com/login',
            'redis-default-logins||cache.example.com:6379',
            'tech-detect|nginx|https://shop.example.com/',
            'tech-detect|php|https://shop.example.com/',
        ])

    def test_a_cve_template(self):
        f = self.findings['CVE-2021-44228||https://shop.example.com/api/search']
        self.assertEqual(f.title, 'Apache Log4j2 Remote Code Injection')
        self.assertEqual(f.severity, 'Critical')
        self.assertEqual(f.cve, 'CVE-2021-44228')  # nuclei writes cve-ids lowercase
        # OWASP-06: a CVE's CWE describes the vendor's product, not our code.
        self.assertEqual(f.cwe, '')
        self.assertEqual(f.cvssv3_score, 10.0)
        self.assertEqual(f.mitigation, 'Upgrade to Log4j 2.17.1 or later.')
        self.assertEqual(f.refs.splitlines(), ['https://logging.example.invalid/security.html',
                                               'https://nvd.example.invalid/CVE-2021-44228'])
        self.assertEqual(f.file_path, 'https://shop.example.com/api/search')
        # The exact request (payload, one-off OAST host) is evidence, not identity.
        self.assertIn('c0ffee.oast.example.invalid', f.dast_evidence['uri'])
        self.assertNotIn('oast', f.unique_id_from_tool)
        self.assertEqual(f.dast_evidence.get('method'), 'GET')

    def test_the_same_template_on_two_hosts_is_two_findings(self):
        self.assertIn('CVE-2021-44228||https://api.example.com/api/search', self.findings)
        self.assertIn('CVE-2021-44228||https://shop.example.com/api/search', self.findings)

    def test_a_template_without_a_cve_keeps_its_cwe(self):
        self.assertEqual(self.findings['missing-hsts||https://shop.example.com/login'].cwe, '319')
        self.assertEqual(self.findings['missing-hsts||https://shop.example.com/login'].refs,
                         'https://owasp.example.invalid/hsts')

    def test_a_network_template(self):
        f = self.findings['redis-default-logins||cache.example.com:6379']
        self.assertEqual(f.severity, 'High')
        self.assertEqual(f.file_path, 'cache.example.com:6379')
        self.assertIn('redis_version:7.2.4', f.description)

    def test_severity_table(self):
        self.assertEqual(self.findings['tech-detect|nginx|https://shop.example.com/'].severity, 'Info')
        # nuclei's own "unknown" is a deliberate Info, not an unrecognised word.
        self.assertEqual(self.findings['exposed-gitlab-runner-token||https://shop.example.com/.gitlab-ci.yml'].severity,
                         'Info')

    def test_an_unknown_word_reads_as_info_with_a_warning(self):
        items = _nuclei_lines()
        items[0]['info']['severity'] = 'urgent'
        payload = '\n'.join(json.dumps(i) for i in items)
        with self.assertLogs('services.parsers.severity_words', level='WARNING') as logs:
            result = _parse(NUCLEI, payload, 'n.jsonl')
        self.assertEqual(_by_uid(result.findings)['CVE-2021-44228||https://shop.example.com/api/search'].severity,
                         'Info')
        self.assertIn("'urgent': 1", logs.records[0].getMessage())

    def test_known_words_log_nothing(self):
        with self.assertNoLogs('services.parsers.severity_words', level='WARNING'):
            fx.parse_fixture(NUCLEI, 'findings.jsonl')

    def test_tags_and_class(self):
        for f in self.findings.values():
            self.assertEqual(f.tags, ['nuclei', 'dast'])
            self.assertEqual(scan_class_from_tags(f.tags), CLASS_VULNERABILITY)
            self.assertEqual(_classify(f, NUCLEI), 'dast')

    def test_template_tags_never_become_class_tags(self):
        # A template tagged "secret" or "license" must not move the finding
        # into another scan class; that would change what close-old may touch.
        items = _nuclei_lines()
        items[0]['info']['tags'] = ['secret', 'license', 'misconfig']
        f = _parse(NUCLEI, '\n'.join(json.dumps(i) for i in items), 'n.jsonl').findings[0]
        self.assertEqual(scan_class_from_tags(f.tags), CLASS_VULNERABILITY)


class NucleiFormatTests(unittest.TestCase):
    def test_json_array_export_reads_like_jsonl(self):
        self.assertEqual(_summary(fx.parse_fixture(NUCLEI, 'findings.json').findings),
                         _summary(fx.parse_fixture(NUCLEI, 'findings.jsonl').findings))

    def test_older_key_names(self):
        findings = _by_uid(fx.parse_fixture(NUCLEI, 'findings_legacy_keys.jsonl').findings)
        self.assertEqual(sorted(findings), ['git-config||https://legacy.example.com/.git/config',
                                            'tech-detect|apache|https://legacy.example.com/'])
        self.assertEqual(findings['git-config||https://legacy.example.com/.git/config'].severity, 'Medium')

    def test_a_single_pretty_printed_object(self):
        payload = json.dumps(_nuclei_lines()[4], indent=2)
        findings = _parse(NUCLEI, payload, 'one.json').findings
        self.assertEqual([f.unique_id_from_tool for f in findings], ['missing-hsts||https://shop.example.com/login'])

    def test_row_order_does_not_change_the_result(self):
        payload = '\n'.join(json.dumps(i) for i in reversed(_nuclei_lines()))
        self.assertEqual(_summary(_parse(NUCLEI, payload, 'n.jsonl').findings),
                         _summary(fx.parse_fixture(NUCLEI, 'findings.jsonl').findings))

    def test_one_finding_reported_twice_is_one_finding(self):
        items = _nuclei_lines()
        again = dict(items[4], **{'matched-at': 'https://shop.example.com/login?next=/'})
        findings = _parse(NUCLEI, '\n'.join(json.dumps(i) for i in items + [again]), 'n.jsonl').findings
        self.assertEqual(len(findings), 7)
        self.assertEqual(len(_by_uid(findings)), 7)

    def test_a_fuzzing_parameter_is_part_of_the_identity(self):
        base = {'template-id': 'sqli-error-based', 'info': {'name': 'SQLi', 'severity': 'high'},
                'type': 'http', 'matched-at': 'https://shop.example.com/search?q=1%27&c=2',
                'is_fuzzing_result': True, 'fuzzing_method': 'GET'}
        payload = '\n'.join(json.dumps(dict(base, fuzzing_parameter=p)) for p in ('q', 'c'))
        findings = _by_uid(_parse(NUCLEI, payload, 'n.jsonl').findings)
        self.assertEqual(sorted(findings), ['sqli-error-based||https://shop.example.com/search|c',
                                            'sqli-error-based||https://shop.example.com/search|q'])
        self.assertEqual(findings['sqli-error-based||https://shop.example.com/search|q'].endpoint_param, 'q')


class NucleiCompletenessTests(unittest.TestCase):
    def test_findings_never_close(self):
        result = fx.parse_fixture(NUCLEI, 'findings.jsonl')
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)
        self.assertFalse(result.may_close_old)

    def test_empty_output_is_a_clean_run_that_cannot_close(self):
        # `nuclei -jsonl` writes nothing when it finds nothing; a failed run
        # writes nothing too.
        for filename in ('empty.jsonl', 'empty_array.json'):
            with self.subTest(fixture=filename):
                result = fx.parse_fixture(NUCLEI, filename)
                self.assertIs(result.format_valid, True)
                self.assertIsNone(result.scan_complete)
                self.assertEqual(result.findings, [])

    def test_not_nuclei_output(self):
        for payload in ('{"unrelated": true}', '[{"unrelated": true}]', 'null', '[1, 2]',
                        '{"template-id": "x"}',  # no info block
                        '{"template-id": "x", "info": {"name": "x", "severity": "low"}}',  # nowhere matched
                        fx.read_fixture(NUCLEI, 'findings.jsonl').decode() + '{"template-id": "x", "info": {"na',
                        fx.read_fixture('Gitleaks Scan', 'findings.json').decode()):
            with self.subTest(payload=payload[:40]):
                result = _parse(NUCLEI, payload, 'x.jsonl')
                self.assertIs(result.format_valid, False, result.diagnostics)
                self.assertEqual(result.findings, [])
                with self.assertRaises(ParseError):
                    _predefined_parsers()[NUCLEI].parse(io.BytesIO(payload.encode()), 'x.jsonl')


class BurpMappingTests(unittest.TestCase):
    def setUp(self):
        self.result = fx.parse_fixture(BURP, 'findings.xml')
        self.findings = _by_uid(self.result.findings)

    def test_identities(self):
        self.assertEqual(sorted(self.findings), [
            '1049088|https://api.example.com|/search [q URL parameter]',
            '1049088|https://shop.example.com|/search [category URL parameter]',
            '1049088|https://shop.example.com|/search [q URL parameter]',
            '134217728|Custom check: debug endpoint exposed|https://shop.example.com|/debug',
            '134217728|Custom check: verbose server banner|https://shop.example.com|/debug',
            '16777472|https://shop.example.com|/',
            '16777984|https://shop.example.com|/',
            '2097920|https://shop.example.com:8443|/profile [name parameter]',
            '2098688|https://shop.example.com|/account/email',
        ])

    def test_fields(self):
        f = self.findings['1049088|https://shop.example.com|/search [q URL parameter]']
        self.assertEqual(f.title, 'SQL injection')
        self.assertEqual(f.severity, 'High')
        self.assertEqual(f.cwe, '89')
        self.assertEqual(f.cve, '')
        self.assertEqual(f.file_path, 'https://shop.example.com/search')
        self.assertEqual(f.endpoint_param, 'q URL parameter')
        self.assertEqual(f.endpoint_method, 'GET')
        self.assertEqual(f.dast_evidence['method'], 'GET')
        self.assertEqual(f.dast_evidence['param'], 'q URL parameter')
        self.assertEqual(f.dast_evidence['uri'], 'https://shop.example.com/search')
        self.assertEqual(f.refs.splitlines(), ['https://docs.example.invalid/web-security/sql-injection',
                                               'https://docs.example.invalid/cheatsheets/sqli'])
        self.assertIn('Firm', f.description)
        self.assertIn('parameterized queries', f.mitigation)
        self.assertEqual(f.tags, ['burp', 'dast'])
        self.assertEqual(_classify(f, BURP), 'dast')

    def test_the_serial_number_is_not_identity(self):
        # Burp numbers issues afresh in every export; a later export lists them
        # in another order under new serial numbers.
        self.assertEqual(_summary(fx.parse_fixture(BURP, 'findings_reordered.xml').findings),
                         _summary(self.result.findings))
        for uid in self.findings:
            self.assertNotIn('5170528452375458816', uid)

    def test_extension_issues_are_kept_apart_by_name(self):
        # Every extension-generated issue shares type 0x08000000.
        custom = [u for u in self.findings if u.startswith('134217728|')]
        self.assertEqual(len(custom), 2)

    def test_the_host_is_case_folded_and_keeps_its_port(self):
        f = self.findings['2097920|https://shop.example.com:8443|/profile [name parameter]']
        self.assertEqual(f.file_path, 'https://shop.example.com:8443/profile')
        self.assertEqual(f.endpoint_method, 'POST')
        self.assertEqual(f.cwe, '79')

    def test_severity_table(self):
        self.assertEqual(self.findings['16777984|https://shop.example.com|/'].severity, 'Low')
        self.assertEqual(self.findings['16777472|https://shop.example.com|/'].severity, 'Info')  # Information
        self.assertEqual(self.findings['2098688|https://shop.example.com|/account/email'].severity, 'Info')
        self.assertEqual(
            self.findings['134217728|Custom check: debug endpoint exposed|https://shop.example.com|/debug'].severity,
            'Medium')

    def test_known_words_log_nothing(self):
        with self.assertNoLogs('services.parsers.severity_words', level='WARNING'):
            fx.parse_fixture(BURP, 'findings.xml')

    def test_an_unknown_word_reads_as_info_with_a_warning(self):
        payload = fx.read_fixture(BURP, 'findings.xml').decode().replace(
            '<severity>Medium</severity>', '<severity>Severe</severity>')
        with self.assertLogs('services.parsers.severity_words', level='WARNING') as logs:
            result = _parse(BURP, payload, 'b.xml')
        f = _by_uid(result.findings)['134217728|Custom check: debug endpoint exposed|https://shop.example.com|/debug']
        self.assertEqual(f.severity, 'Info')
        self.assertIn("'severe': 1", logs.records[0].getMessage())

    def test_issue_html_is_stored_as_data_and_sanitised_when_rendered(self):
        from utils.helpers import format_dd_text
        payload = fx.read_fixture(BURP, 'findings.xml').decode().replace(
            'The debug endpoint answered without authentication.',
            '<script>alert(1)</script><p>The debug endpoint answered.</p>')
        f = _by_uid(_parse(BURP, payload, 'b.xml').findings)[
            '134217728|Custom check: debug endpoint exposed|https://shop.example.com|/debug']
        self.assertIn('<script>alert(1)</script>', f.description)  # stored verbatim: it is data
        rendered = str(format_dd_text(f.description))
        self.assertNotIn('<script', rendered)
        self.assertIn('The debug endpoint answered.', rendered)


class BurpCompletenessTests(unittest.TestCase):
    def test_an_export_never_closes(self):
        # Burp's XML export is the issues someone selected, not a whole scan.
        result = fx.parse_fixture(BURP, 'findings.xml')
        self.assertIsNone(result.scan_complete)
        self.assertFalse(result.may_close_old)
        empty = fx.parse_fixture(BURP, 'empty.xml')
        self.assertIs(empty.format_valid, True)
        self.assertIsNone(empty.scan_complete)
        self.assertEqual(empty.findings, [])

    def test_xxe_is_refused(self):
        with open(os.path.join(FIXTURES, BURP, 'invalid', 'xxe.xml'), 'rb') as fh:
            payload = fh.read()
        result = _parse(BURP, payload, 'xxe.xml')
        self.assertIs(result.format_valid, False)
        self.assertEqual(result.findings, [])
        with self.assertRaises(ParseError):
            _predefined_parsers()[BURP].parse(io.BytesIO(payload), 'xxe.xml')

    def test_not_a_burp_export(self):
        issue = re.search(r'<issue>.*?</issue>', fx.read_fixture(BURP, 'findings.xml').decode(), re.S).group(0)
        for payload in ('<issues><issue><name>x</name></issue></issues>',  # no host, no type
                        '<issues>' + re.sub(r'<host[^>]*>.*?</host>', '', issue) + '</issues>',
                        fx.read_fixture('ZAP Scan', 'findings.xml').decode(),
                        '<issues><issue>'):
            with self.subTest(payload=payload[:40]):
                result = _parse(BURP, payload, 'x.xml')
                self.assertIs(result.format_valid, False, result.diagnostics)
                self.assertEqual(result.findings, [])
                with self.assertRaises(ParseError):
                    _predefined_parsers()[BURP].parse(io.BytesIO(payload.encode()), 'x.xml')


class DastCatalogTests(unittest.TestCase):
    def test_neither_ever_closes(self):
        from services import scanner_catalog_service as catalog
        for key in (NUCLEI, BURP):
            with self.subTest(key=key):
                tool = SimpleNamespace(parser_definition_id=None, parser_key=key)
                self.assertEqual(catalog.closing_capability(tool), catalog.NEVER_CLOSES)

    def test_catalog_category(self):
        from services.scanner_catalog_service import DEFAULT_SCANNERS
        entries = {name: (parser_key, category, aliases) for name, parser_key, category, aliases, _ in DEFAULT_SCANNERS}
        self.assertEqual(entries[NUCLEI], (NUCLEI, 'dast', ()))
        self.assertEqual(entries[BURP], (BURP, 'dast', ()))


if __name__ == '__main__':
    unittest.main()
