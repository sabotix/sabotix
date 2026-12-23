"""PARSE-03 — infrastructure scanners: Tenable Nessus (`Tenable Scan`, .nessus XML)
and OpenVAS / Greenbone (`OpenVAS Parser`, XML; alias `OpenVAS Parser v2`).

Identity is the tool's own id (plugin id, NVT OID) plus host and port: the same
plugin on two hosts, or on two ports of one host, is two findings. Both formats
state whether the scan finished, so a finished scan closes old findings and an
unfinished one does not. Pure Python: no database.
"""
import io
import os
import re
import sys
import unittest
import xml.etree.ElementTree as StdET  # tests only: re-serialising a fixture in another order
from types import SimpleNamespace

import defusedxml.ElementTree as DefusedET

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import parser_fixtures as fx
from services.parsers import ParseError, _predefined_parsers
from services.parsers.base import CLASS_VULNERABILITY, scan_class_from_tags

TENABLE = 'Tenable Scan'
OPENVAS = 'OpenVAS Parser'
FIXTURES = fx.FIXTURE_ROOT


def _parse(key, payload, filename='report.xml'):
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


def _invalid(key, filename):
    with open(os.path.join(FIXTURES, key, 'invalid', filename), 'rb') as fh:
        return fh.read()


def _reversed_children(payload, parent_tags):
    """The same document with the children of every `parent_tags` element in reverse order."""
    root = DefusedET.fromstring(payload)
    for elem in root.iter():
        if elem.tag in parent_tags:
            children = list(elem)
            for child in children:
                elem.remove(child)
            head = [c for c in children if c.tag == 'HostProperties']
            rest = [c for c in children if c.tag != 'HostProperties']
            for child in head + rest[::-1]:
                elem.append(child)
    return StdET.tostring(root)


NESSUS_UIDS = [
    '104743|10.0.0.5|443/tcp',
    '104743|web02.example.com|443/tcp',
    '11219|web02.example.com|443/tcp',
    '11219|web02.example.com|80/tcp',
    '156014|10.0.0.5|8080/tcp',
    '187201|10.0.0.5|22/tcp',
    '19506|10.0.0.5|0/tcp',
    '42873|10.0.0.5|443/tcp',
]


class NessusMappingTests(unittest.TestCase):
    def setUp(self):
        self.result = fx.parse_fixture(TENABLE, 'findings.nessus')
        self.findings = _by_uid(self.result.findings)

    def test_identities(self):
        self.assertEqual(sorted(self.findings), NESSUS_UIDS)

    def test_a_cve_plugin(self):
        f = self.findings['187201|10.0.0.5|22/tcp']
        self.assertEqual(f.title, 'OpenSSH < 9.6 Multiple Vulnerabilities')
        self.assertEqual(f.severity, 'Medium')
        self.assertEqual(f.cve, 'CVE-2023-48795')
        # Every CVE the plugin names stays readable on the finding.
        for cve in ('CVE-2023-48795', 'CVE-2023-51384', 'CVE-2023-51385'):
            self.assertIn(cve, f.description)
        # OWASP-06: the plugin's CWE xref belongs to OpenSSH, not to our code.
        self.assertEqual(f.cwe, '')
        self.assertEqual(f.cvssv3_score, 6.5)
        self.assertEqual(f.mitigation, 'Upgrade to OpenSSH version 9.6 or later.')
        self.assertEqual(f.refs.splitlines(), ['https://openssh.example.invalid/txt/release-9.6',
                                               'https://terrapin.example.invalid/'])
        self.assertEqual(f.file_path, '10.0.0.5:22/tcp')
        self.assertIn('db01.example.com', f.description)
        self.assertIn('Installed version : 8.9p1', f.dast_evidence['evidence'])
        self.assertEqual(f.tags, ['nessus', 'dast'])

    def test_a_plugin_without_a_cve_keeps_its_cwe(self):
        self.assertEqual(self.findings['104743|10.0.0.5|443/tcp'].cwe, '327')
        self.assertEqual(self.findings['104743|10.0.0.5|443/tcp'].cve, '')

    def test_a_cwe_element_is_not_used_when_there_is_a_cve(self):
        f = self.findings['156014|10.0.0.5|8080/tcp']
        self.assertEqual(f.cve, 'CVE-2021-44228')
        self.assertEqual(f.cwe, '')

    def test_the_same_plugin_on_two_hosts_or_ports_is_two_findings(self):
        self.assertIn('104743|10.0.0.5|443/tcp', self.findings)
        self.assertIn('104743|web02.example.com|443/tcp', self.findings)
        self.assertIn('11219|web02.example.com|443/tcp', self.findings)
        self.assertIn('11219|web02.example.com|80/tcp', self.findings)

    def test_a_host_level_item_has_no_port_in_its_location(self):
        self.assertEqual(self.findings['19506|10.0.0.5|0/tcp'].file_path, '10.0.0.5')

    def test_severity_is_nessus_rating(self):
        self.assertEqual({u: f.severity for u, f in self.findings.items()}, {
            '104743|10.0.0.5|443/tcp': 'Medium',
            '104743|web02.example.com|443/tcp': 'Medium',
            '11219|web02.example.com|443/tcp': 'Info',
            '11219|web02.example.com|80/tcp': 'Info',
            '156014|10.0.0.5|8080/tcp': 'Critical',
            '187201|10.0.0.5|22/tcp': 'Medium',
            '19506|10.0.0.5|0/tcp': 'Info',
            '42873|10.0.0.5|443/tcp': 'High',
        })

    def test_without_the_severity_attribute_the_risk_factor_is_read(self):
        payload = fx.read_fixture(TENABLE, 'findings.nessus').decode().replace(
            'severity="3" pluginID="42873"', 'pluginID="42873"')
        f = _by_uid(_parse(TENABLE, payload, 's.nessus').findings)['42873|10.0.0.5|443/tcp']
        self.assertEqual(f.severity, 'High')

    def test_an_unknown_rating_reads_as_info_with_a_warning(self):
        payload = fx.read_fixture(TENABLE, 'findings.nessus').decode().replace(
            'severity="3" pluginID="42873"', 'severity="7" pluginID="42873"')
        with self.assertLogs('services.parsers.severity_words', level='WARNING') as logs:
            result = _parse(TENABLE, payload, 's.nessus')
        self.assertEqual(_by_uid(result.findings)['42873|10.0.0.5|443/tcp'].severity, 'Info')
        self.assertIn("'7': 1", logs.records[0].getMessage())

    def test_known_ratings_log_nothing(self):
        with self.assertNoLogs('services.parsers.severity_words', level='WARNING'):
            fx.parse_fixture(TENABLE, 'findings.nessus')

    def test_row_order_does_not_change_the_result(self):
        payload = _reversed_children(fx.read_fixture(TENABLE, 'findings.nessus'), {'Report', 'ReportHost'})
        self.assertEqual(_summary(_parse(TENABLE, payload, 'r.nessus').findings), _summary(self.result.findings))

    def test_class_and_classification(self):
        for f in self.findings.values():
            self.assertEqual(scan_class_from_tags(f.tags), CLASS_VULNERABILITY)
            self.assertEqual(_classify(f, TENABLE), 'dast')


class NessusCompletenessTests(unittest.TestCase):
    def test_a_finished_scan_closes(self):
        result = fx.parse_fixture(TENABLE, 'findings.nessus')
        self.assertIs(result.scan_complete, True)
        self.assertTrue(result.may_close_old)
        clean = fx.parse_fixture(TENABLE, 'empty.nessus')
        self.assertEqual(clean.findings, [])
        self.assertIs(clean.scan_complete, True)

    def test_a_host_without_host_end_means_the_scan_did_not_finish(self):
        result = fx.parse_fixture(TENABLE, 'findings_unfinished_host.nessus')
        self.assertIs(result.format_valid, True)
        self.assertIs(result.scan_complete, False)
        self.assertFalse(result.may_close_old)
        self.assertTrue(any('web02.example.com' in d for d in result.diagnostics), result.diagnostics)
        self.assertEqual(len(result.findings), 6)

    def test_a_report_with_no_host_cannot_close(self):
        payload = re.sub(r'<ReportHost .*</ReportHost>', '', fx.read_fixture(TENABLE, 'empty.nessus').decode(),
                         flags=re.S)
        result = _parse(TENABLE, payload, 'n.nessus')
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)

    def test_refused_input(self):
        for label, payload in (('xxe', _invalid(TENABLE, 'xxe.nessus')),
                               ('v1', _invalid(TENABLE, 'v1.nessus')),
                               ('csv', b'Plugin ID,CVE,CVSS v2.0 Base Score,Risk,Host\n19506,,,None,10.0.0.5\n'),
                               ('no plugin id', fx.read_fixture(TENABLE, 'findings.nessus').replace(
                                   b' pluginID="42873"', b'')),
                               ('openvas', fx.read_fixture(OPENVAS, 'findings.xml'))):
            with self.subTest(label=label):
                result = _parse(TENABLE, payload, f'{label}.nessus')
                self.assertIs(result.format_valid, False, result.diagnostics)
                self.assertEqual(result.findings, [])
                with self.assertRaises(ParseError):
                    _predefined_parsers()[TENABLE].parse(io.BytesIO(payload), f'{label}.nessus')

    def test_a_csv_upload_is_told_to_export_nessus(self):
        result = _parse(TENABLE, b'Plugin ID,CVE,Host\n19506,,10.0.0.5\n', 'scan.csv')
        self.assertTrue(any('.nessus' in d for d in result.diagnostics), result.diagnostics)


OPENVAS_SSH = '1.3.6.1.4.1.25623.1.0.104845'
OPENVAS_JAVA = '1.3.6.1.4.1.25623.1.0.832082'


class OpenVasMappingTests(unittest.TestCase):
    def setUp(self):
        self.result = fx.parse_fixture(OPENVAS, 'findings.xml')
        self.findings = _by_uid(self.result.findings)

    def test_one_finding_per_result(self):
        self.assertEqual(len(self.result.findings), 7)
        self.assertEqual(len(self.findings), 7)

    def test_identity_is_oid_host_and_port(self):
        for uid in (f'{OPENVAS_SSH}|192.0.2.10|22/tcp', f'{OPENVAS_SSH}|192.0.2.11|22/tcp',
                    '1.3.6.1.4.1.25623.1.0.108031|192.0.2.10|443/tcp',
                    '1.3.6.1.4.1.25623.1.0.103190|192.0.2.10|general/icmp',
                    '1.3.6.1.4.1.25623.1.0.108577|192.0.2.10|general/tcp'):
            self.assertIn(uid, self.findings)

    def test_fields(self):
        f = self.findings[f'{OPENVAS_SSH}|192.0.2.10|22/tcp']
        self.assertEqual(f.title, 'OpenSSH < 9.3p2 Multiple Vulnerabilities')
        self.assertEqual(f.cve, 'CVE-2023-38408')
        self.assertIn('CVE-2023-28531', f.description)
        self.assertEqual(f.cwe, '')
        self.assertEqual(f.cvssv3_score, 9.8)
        self.assertEqual(f.mitigation, 'Update to version 9.3p2 or later.')
        self.assertEqual(f.refs, 'https://openssh.example.invalid/txt/release-9.3p2')  # url refs only
        self.assertEqual(f.file_path, '192.0.2.10:22/tcp')
        self.assertIn('db01.example.com', f.description)
        self.assertIn('Installed version: 8.9p1', f.dast_evidence['evidence'])
        self.assertEqual(f.tags, ['openvas', 'dast'])
        self.assertEqual(_classify(f, OPENVAS), 'dast')

    def test_a_host_level_result_has_no_port_in_its_location(self):
        self.assertEqual(self.findings['1.3.6.1.4.1.25623.1.0.103190|192.0.2.10|general/icmp'].file_path,
                         '192.0.2.10')

    def test_severity_comes_from_the_score(self):
        # The score table puts 9.8 at Critical although GVM's threat says High.
        self.assertEqual({u.split('|', 1)[1] if u.startswith(OPENVAS_SSH) else u: f.severity
                          for u, f in self.findings.items() if not u.startswith(OPENVAS_JAVA)}, {
            '192.0.2.10|22/tcp': 'Critical',
            '192.0.2.11|22/tcp': 'Critical',
            '1.3.6.1.4.1.25623.1.0.108031|192.0.2.10|443/tcp': 'Medium',
            '1.3.6.1.4.1.25623.1.0.103190|192.0.2.10|general/icmp': 'Low',
            '1.3.6.1.4.1.25623.1.0.108577|192.0.2.10|general/tcp': 'Info',
        })

    def test_without_a_score_the_threat_word_is_read(self):
        payload = fx.read_fixture(OPENVAS, 'findings.xml').decode().replace(
            '<threat>Medium</threat>\n<severity>5.0</severity>', '<threat>Medium</threat>')
        f = _by_uid(_parse(OPENVAS, payload).findings)['1.3.6.1.4.1.25623.1.0.108031|192.0.2.10|443/tcp']
        self.assertEqual(f.severity, 'Medium')

    def test_a_false_positive_override_reads_as_info_without_a_warning(self):
        payload = fx.read_fixture(OPENVAS, 'findings.xml').decode().replace(
            '<threat>Medium</threat>\n<severity>5.0</severity>', '<threat>False Positive</threat>\n<severity>-1.0</severity>')
        with self.assertNoLogs('services.parsers.severity_words', level='WARNING'):
            f = _by_uid(_parse(OPENVAS, payload).findings)['1.3.6.1.4.1.25623.1.0.108031|192.0.2.10|443/tcp']
        self.assertEqual(f.severity, 'Info')

    def test_an_unknown_threat_reads_as_info_with_a_warning(self):
        payload = fx.read_fixture(OPENVAS, 'findings.xml').decode().replace(
            '<threat>Medium</threat>\n<severity>5.0</severity>', '<threat>Alarm</threat>')
        with self.assertLogs('services.parsers.severity_words', level='WARNING') as logs:
            f = _by_uid(_parse(OPENVAS, payload).findings)['1.3.6.1.4.1.25623.1.0.108031|192.0.2.10|443/tcp']
        self.assertEqual(f.severity, 'Info')
        self.assertIn("'alarm': 1", logs.records[0].getMessage())

    def test_one_nvt_twice_on_one_port_is_told_apart_by_its_evidence(self):
        # Two vulnerable Java runtimes on one host: same NVT, same host, same
        # "port". Only the result text (the install path) separates them.
        java = sorted(u for u in self.findings if u.startswith(OPENVAS_JAVA))
        self.assertEqual(len(java), 2)
        self.assertTrue(all(u.startswith(f'{OPENVAS_JAVA}|192.0.2.10|general/tcp|') for u in java))

    def test_row_order_does_not_change_the_result(self):
        payload = _reversed_children(fx.read_fixture(OPENVAS, 'findings.xml'), {'results'})
        self.assertEqual(_summary(_parse(OPENVAS, payload).findings), _summary(self.result.findings))

    def test_the_gmp_response_wrapper(self):
        result = fx.parse_fixture(OPENVAS, 'findings_get_reports_response.xml')
        self.assertEqual(len(result.findings), 3)
        self.assertIs(result.scan_complete, True)

    def test_the_v2_alias_is_the_same_parser(self):
        parsers = _predefined_parsers()
        self.assertIs(type(parsers['OpenVAS Parser v2']), type(parsers[OPENVAS]))


class OpenVasCompletenessTests(unittest.TestCase):
    def test_a_done_scan_closes(self):
        self.assertIs(fx.parse_fixture(OPENVAS, 'findings.xml').scan_complete, True)
        clean = fx.parse_fixture(OPENVAS, 'empty.xml')
        self.assertEqual(clean.findings, [])
        self.assertIs(clean.scan_complete, True)

    def test_a_stopped_scan_cannot_close(self):
        result = fx.parse_fixture(OPENVAS, 'findings_stopped.xml')
        self.assertEqual(len(result.findings), 2)
        self.assertIs(result.scan_complete, False)
        self.assertTrue(any('Stopped' in d for d in result.diagnostics), result.diagnostics)

    def test_no_run_status_cannot_close(self):
        payload = re.sub(r'<scan_run_status>.*?</scan_run_status>', '',
                         fx.read_fixture(OPENVAS, 'findings.xml').decode())
        self.assertIsNone(_parse(OPENVAS, payload).scan_complete)

    def test_refused_input(self):
        for label, payload in (('xxe', _invalid(OPENVAS, 'xxe.xml')),
                               ('nessus', fx.read_fixture(TENABLE, 'findings.nessus')),
                               ('no oid', fx.read_fixture(OPENVAS, 'findings.xml').replace(
                                   b'<nvt oid="1.3.6.1.4.1.25623.1.0.108031">', b'<nvt>')),
                               ('csv', b'IP,Hostname,Port,Port Protocol,CVSS,Severity,NVT Name\n')):
            with self.subTest(label=label):
                result = _parse(OPENVAS, payload)
                self.assertIs(result.format_valid, False, result.diagnostics)
                self.assertEqual(result.findings, [])
                with self.assertRaises(ParseError):
                    _predefined_parsers()[OPENVAS].parse(io.BytesIO(payload), 'x.xml')


class InfraCatalogTests(unittest.TestCase):
    def test_both_close_old_findings(self):
        from services import scanner_catalog_service as catalog
        for key in (TENABLE, OPENVAS, 'OpenVAS Parser v2'):
            with self.subTest(key=key):
                tool = SimpleNamespace(parser_definition_id=None, parser_key=key)
                self.assertEqual(catalog.closing_capability(tool), catalog.CLOSES)

    def test_catalog_category_and_alias(self):
        from services.scanner_catalog_service import DEFAULT_SCANNERS
        entries = {name: (parser_key, category, aliases) for name, parser_key, category, aliases, _ in DEFAULT_SCANNERS}
        self.assertEqual(entries[TENABLE], (TENABLE, 'dast', ()))
        self.assertEqual(entries[OPENVAS], (OPENVAS, 'dast', ('OpenVAS Parser v2',)))


if __name__ == '__main__':
    unittest.main()
