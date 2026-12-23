"""PARSE-04 half B — the parsers read real reports the way the golden summaries say.

Real samples live next to the synthetic fixtures as `real-<source>-<name>.<ext>`
(sources and licences: tests/fixtures/parsers/THIRD_PARTY.md, "Half B"). Each
has a hand-checked `<file>.expected.json`: count, severities, completeness,
every identity (as a hash), the first findings field by field, and how the
result differs from DefectDojo's own unit test for the same file.

Also the ZAP fixes this task made: instances of one alert that share an
identity become one finding (organizer decision, 2026-09-29); the risk is
ZAP's riskcode, not any severity word in "Risk (Confidence)"; cweid -1 is no CWE.

Pure Python: no database.
"""
import collections
import hashlib
import io
import json
import os
import sys
import unittest
import xml.etree.ElementTree as StdET  # tests only: re-serialising a sample in another order

import defusedxml.ElementTree as DefusedET

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import parser_fixtures as fx
from services.parsers import _predefined_parsers

ZAP = 'ZAP Scan'


def _zap(alerts, site='https://shop.example.com'):
    return (f'<?xml version="1.0"?><OWASPZAPReport version="2.16.1"><site name="{site}"><alerts>'
            + ''.join(alerts) + '</alerts></site></OWASPZAPReport>').encode()


def _alert(name, risk, instances, cwe='200', riskcode=None):
    code = f'<riskcode>{riskcode}</riskcode>' if riskcode is not None else ''
    body = ''.join(
        f'<instance><uri>{uri}</uri><method>{method}</method><param>{param}</param>'
        f'<attack></attack><evidence>{evidence}</evidence></instance>'
        for uri, method, param, evidence in instances)
    return (f'<alertitem><pluginid>10096</pluginid><alert>{name}</alert>{code}<riskdesc>{risk}</riskdesc>'
            f'<desc>&lt;p&gt;A timestamp was disclosed.&lt;/p&gt;</desc><solution>Remove it.</solution>'
            f'<cweid>{cwe}</cweid><instances>{body}</instances></alertitem>')


def _parse_zap(payload):
    return _predefined_parsers()[ZAP].parse_report(io.BytesIO(payload), 'zap.xml').findings


class ZapSameIdentityInstancesTests(unittest.TestCase):
    URI = 'https://shop.example.com/vulnerabilities/javascript'

    def _timestamps(self, order=1):
        instances = [(self.URI, 'GET', '', ts) for ts in ('1596290540', '1596290541', '1596290539')]
        return [_alert('Timestamp Disclosure - Unix', 'Informational (Low)', instances[::order])]

    def test_instances_of_one_alert_on_one_request_are_one_finding(self):
        findings = _parse_zap(_zap(self._timestamps()))
        self.assertEqual(len(findings), 1)
        f = findings[0]
        # DAST-08: the plugin id, not the alert name, leads the identity.
        self.assertEqual(f.unique_id_from_tool, f'10096|{self.URI}|GET|')
        self.assertEqual(f.severity, 'Info')
        self.assertIn('3 instances', f.description)
        # Every distinct evidence value is listed, sorted.
        listed = [line for line in f.description.splitlines() if line.startswith('- `')]
        self.assertEqual(listed, ['- `1596290539`', '- `1596290540`', '- `1596290541`'])

    def test_the_collapsed_finding_does_not_depend_on_report_order(self):
        forward = _parse_zap(_zap(self._timestamps(1)))
        backward = _parse_zap(_zap(self._timestamps(-1)))
        self.assertEqual(forward, backward)

    def test_the_highest_severity_wins(self):
        uri = self.URI
        alerts = [_alert('Same Alert', 'Low (Medium)', [(uri, 'GET', 'q', 'a')]),
                  _alert('Same Alert', 'High (Medium)', [(uri, 'GET', 'q', 'b')])]
        for order in (1, -1):
            with self.subTest(order=order):
                findings = _parse_zap(_zap(alerts[::order]))
                self.assertEqual([f.severity for f in findings], ['High'])

    def test_the_evidence_list_is_capped(self):
        instances = [(self.URI, 'GET', '', f'{1596290500 + n}') for n in range(40)]
        f = _parse_zap(_zap([_alert('Timestamp Disclosure - Unix', 'Informational (Low)', instances)]))[0]
        self.assertIn('40 instances', f.description)
        listed = [line for line in f.description.splitlines() if line.startswith('- `')]
        self.assertEqual(len(listed), 10)
        self.assertIn('30 more', f.description)

    def test_distinct_requests_stay_apart_and_keep_their_text(self):
        # A finding that is alone under its identity is exactly what it was.
        alerts = [_alert('X-Content-Type-Options Header Missing', 'Low (Medium)',
                         [(self.URI, 'GET', 'x-content-type-options', ''),
                          (self.URI + '/other', 'GET', 'x-content-type-options', '')])]
        findings = _parse_zap(_zap(alerts))
        self.assertEqual(len(findings), 2)
        for f in findings:
            self.assertNotIn('instances', f.description)

    def test_zaps_no_cwe_marker_is_no_cwe(self):
        # ZAP writes <cweid>-1</cweid> for an alert without a CWE
        # ("Authentication Request Identified" in DefectDojo's 2.16.1 sample).
        for cweid, expected in (('-1', ''), ('0', ''), ('', ''), ('352', '352')):
            with self.subTest(cweid=cweid):
                alert = _alert('Authentication Request Identified', 'Informational (Low)',
                               [(self.URI, 'POST', 'username', '')], cwe=cweid)
                self.assertEqual(_parse_zap(_zap([alert]))[0].cwe, expected)

    def test_the_confidence_in_riskdesc_is_not_the_severity(self):
        # ZAP's riskdesc is "Risk (Confidence)". Reading any severity word in it
        # rated "Low (Medium)" as Medium and "Informational (Medium)" as Medium:
        # 84 of 146 alerts in DefectDojo's ZAP samples (PARSE-04).
        cases = [('Low (Medium)', '1', 'Low'), ('Informational (Medium)', '0', 'Info'),
                 ('Medium (High)', '2', 'Medium'), ('Low (High)', '1', 'Low'),
                 ('High (Low)', '3', 'High'), ('Informational (Low)', '0', 'Info'),
                 # No riskcode: the risk word, before the confidence.
                 ('Low (High)', None, 'Low'), ('Informational (Medium)', None, 'Info'),
                 ('Medium (Low)', None, 'Medium')]
        for riskdesc, riskcode, expected in cases:
            with self.subTest(riskdesc=riskdesc, riskcode=riskcode):
                alert = _alert('Private IP Disclosure', riskdesc, [(self.URI, 'GET', '', '10.0.0.1')],
                               riskcode=riskcode)
                self.assertEqual(_parse_zap(_zap([alert]))[0].severity, expected)

    def test_an_unknown_risk_reads_as_info_with_a_warning(self):
        alert = _alert('Odd Alert', 'Severe (High)', [(self.URI, 'GET', '', 'x')], riskcode='7')
        with self.assertLogs('services.parsers.severity_words', level='WARNING') as logs:
            findings = _parse_zap(_zap([alert]))
        self.assertEqual(findings[0].severity, 'Info')
        self.assertIn("'7': 1", logs.records[0].getMessage())

    def test_a_real_report_has_no_repeated_identity(self):
        result = fx.parse_fixture(ZAP, 'real-defectdojo-dvwa-baseline-dojo.xml')
        uids = [f.unique_id_from_tool for f in result.findings]
        self.assertEqual(len(uids), len(set(uids)))


# ---------------------------------------------------------------------------
# Golden summaries
# ---------------------------------------------------------------------------

HALF_B = ('GitLab SAST Report', 'GitLab Dependency Scanning Report', 'GitLab Container Scan',
          'GitLab Secret Detection Report', 'GitLab DAST Report', 'Checkov Scan', 'KICS Scan', 'Nuclei Scan',
          'Burp Scan', 'Tenable Scan', 'OpenVAS Parser', 'ZAP Scan', 'Fortify Scan')
FIELDS = ('unique_id_from_tool', 'title', 'severity', 'cve', 'cwe', 'component_name', 'component_version',
          'file_path', 'line')
ORDER = ('Critical', 'High', 'Medium', 'Low', 'Info')


def _goldens():
    for key in HALF_B:
        directory = fx.fixture_dir(key)
        for name in sorted(os.listdir(directory)):
            if name.startswith('real-') and name.endswith('.expected.json'):
                yield key, name[:-len('.expected.json')]


def _summary(result):
    uids = sorted(f.unique_id_from_tool for f in result.findings)
    sev = collections.Counter(f.severity for f in result.findings)
    first = sorted(result.findings, key=lambda f: f.unique_id_from_tool)[:10]
    return {
        'format_valid': result.format_valid,
        'scan_complete': result.scan_complete,
        'count': len(result.findings),
        'severities': {s: sev[s] for s in ORDER if sev[s]},
        'uids_sha256': hashlib.sha256('\n'.join(uids).encode()).hexdigest(),
        'first_findings_by_uid': [{k: getattr(f, k) for k in FIELDS} for f in first],
    }


#: Per scanner, the elements whose children are report rows (XML) or the lists
#: that are (JSON). Reversing them is a report in another row order; nothing
#: else is reordered, since a Fortify trace or a Nessus host's properties are
#: structure, not rows.
_XML_ROWS = {'Burp Scan': {'issues'}, 'Tenable Scan': {'Report', 'ReportHost'},
             'OpenVAS Parser': {'results'}, 'ZAP Scan': {'alerts', 'instances'},
             'Fortify Scan': {'Vulnerabilities'}}


def _local(tag):
    return tag.rsplit('}', 1)[-1]


def _reordered(key, payload):
    """The same report with its rows in reverse order, or None when the format has none to move."""
    if payload[:2] == b'PK':
        return None  # an FPR is a zip; its audit.fvdl is covered by the .fvdl sample
    if key in _XML_ROWS:
        root = DefusedET.fromstring(payload)
        for elem in root.iter():
            if _local(elem.tag) in _XML_ROWS[key]:
                children = list(elem)
                head = [c for c in children if _local(c.tag) == 'HostProperties']
                rows = [c for c in children if _local(c.tag) != 'HostProperties']
                for child in children:
                    elem.remove(child)
                for child in head + rows[::-1]:
                    elem.append(child)
        return StdET.tostring(root)
    text = payload.decode('utf-8')
    if key == 'Nuclei Scan' and not text.lstrip().startswith('['):
        return '\n'.join(reversed([line for line in text.splitlines() if line.strip()])).encode()
    data = json.loads(text)
    if key.startswith('GitLab'):
        data['vulnerabilities'].reverse()
    elif key == 'Checkov Scan':
        reports = data if isinstance(data, list) else [data]
        for report in reports:
            report.get('results', {}).get('failed_checks', []).reverse()
        if isinstance(data, list):
            data.reverse()
    elif key == 'KICS Scan':
        data['queries'].reverse()
        for query in data['queries']:
            query['files'].reverse()
    elif key == 'Nuclei Scan':
        data.reverse()
    return json.dumps(data).encode()


class RealSampleGoldenTests(unittest.TestCase):
    def test_every_half_b_parser_has_real_samples_with_at_least_five_findings(self):
        per_key = collections.Counter()
        for key, name in _goldens():
            with open(os.path.join(fx.fixture_dir(key), name + '.expected.json')) as fh:
                per_key[key] += json.load(fh)['count']
        self.assertEqual({k: n for k, n in per_key.items() if n < 5}, {})
        self.assertEqual(set(per_key), set(HALF_B))

    def test_each_sample_parses_to_its_golden_summary(self):
        for key, name in _goldens():
            with self.subTest(key=key, sample=name):
                with open(os.path.join(fx.fixture_dir(key), name + '.expected.json')) as fh:
                    golden = json.load(fh)
                self.assertEqual(golden['parser_key'], key)
                expected = {k: golden[k] for k in ('format_valid', 'scan_complete', 'count', 'severities',
                                                   'uids_sha256', 'first_findings_by_uid')}
                self.assertEqual(_summary(fx.parse_fixture(key, name)), expected)

    def test_row_order_does_not_change_the_result(self):
        for key, name in _goldens():
            payload = fx.read_fixture(key, name)
            again = _reordered(key, payload)
            if again is None:
                continue
            with self.subTest(key=key, sample=name):
                self.assertNotEqual(again, payload)
                parser = _predefined_parsers()[key]
                self.assertEqual(_summary(parser.parse_report(io.BytesIO(again), name)),
                                 _summary(fx.parse_fixture(key, name)))

    def test_every_golden_names_its_source_and_how_it_was_checked(self):
        for key, name in _goldens():
            with self.subTest(key=key, sample=name):
                with open(os.path.join(fx.fixture_dir(key), name + '.expected.json')) as fh:
                    golden = json.load(fh)
                self.assertRegex(golden['source'], r'^https://(github\.com/DefectDojo|gitlab\.com/gitlab-org)/.+/'
                                                   r'(blob|-/blob)/[0-9a-f]{40}/')
                self.assertTrue(golden['license'])
                self.assertTrue(golden['checked'])
                self.assertTrue(golden['defectdojo']['notes'])


if __name__ == '__main__':
    unittest.main()
