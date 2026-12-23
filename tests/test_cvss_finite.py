"""CVSS-FINITE: a score a report writes as NaN, Infinity or outside 0..10 is not stored; the finding is kept.

`json.loads` accepts `NaN` and `Infinity`, and a report can write `1e999`. PostgreSQL's float column takes NaN, which
then sorts above every number and poisons comparisons (priority scoring reads `cvssv3_score * 10`). The shared readers
in `services/parsers/base.py` now answer None for such a score and note it as unreadable, which makes the report not
complete (it closes nothing, PARSE-09); `ParsedFinding` also cleans a score a parser set directly.

Pure parser tests, no database. Finding identity must not move: `tests/test_parser_identity_lock.py` is the lock.
"""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from services.parsers.universal_v2 import run_definition  # noqa: E402

BAD_SCORES = ("NaN", "Infinity", "-Infinity", "1e999", "11.0", "-1", "10.1")
V3_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"


def trivy_report(cvss_json: str) -> bytes:
    """A Trivy report whose CVSS object is the given JSON text, so NaN and 1e999 can be written as a scanner would."""
    return ('{"SchemaVersion": 2, "CreatedAt": "2026-03-01T00:00:00Z", "ArtifactName": "app", '
            '"ArtifactType": "filesystem", "Results": [{"Target": "requirements.txt", "Class": "lang-pkgs", '
            '"Type": "pip", "Vulnerabilities": [{"VulnerabilityID": "CVE-2026-11111", "PkgName": "lib", '
            '"InstalledVersion": "1.0", "FixedVersion": "1.1", "Severity": "HIGH", "Title": "A flaw", '
            '"Description": "Denial of service.", "CVSS": ' + cvss_json + '}]}]}').encode()


def trivy_cvss(nvd_score: str, redhat_score: str | None = None) -> str:
    cvss = '{"nvd": {"V3Score": %s, "V3Vector": "%s"}' % (nvd_score, V3_VECTOR)
    if redhat_score is not None:
        cvss += ', "redhat": {"V3Score": %s, "V3Vector": "%s"}' % (redhat_score, V3_VECTOR)
    return cvss + '}'


def dependency_check_json(score: str) -> bytes:
    return ('{"dependencies": [{"fileName": "lib-1.0.jar", "filePath": "/app/lib-1.0.jar", "vulnerabilities": '
            '[{"name": "CVE-2026-11111", "severity": "HIGH", "description": "Denial of service in lib.", '
            '"cvssv3": {"baseScore": %s}}]}]}' % score).encode()


def dependency_check_xml(score: str) -> bytes:
    return f"""<?xml version="1.0"?>
<analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.4.0.xsd">
 <projectInfo><name>app</name><reportDate>2026-03-01T00:00:00Z</reportDate></projectInfo>
 <dependencies><dependency>
  <fileName>lib-1.0.jar</fileName><filePath>/app/lib-1.0.jar</filePath>
  <vulnerabilities><vulnerability source="NVD">
   <name>CVE-2026-11111</name><severity>HIGH</severity>
   <cvssV3><baseScore>{score}</baseScore><version>3.1</version></cvssV3>
   <description>Denial of service in lib.</description>
  </vulnerability></vulnerabilities>
 </dependency></dependencies>
</analysis>""".encode()


class SharedReaderTest(unittest.TestCase):

    def test_number_value_reads_a_non_finite_number_as_absent(self):
        from services.parsers.base import number_value
        for value in (float('nan'), float('inf'), float('-inf'), 'NaN', 'Infinity', '-inf', '1e999', 10 ** 400):
            with self.subTest(value=value):
                self.assertIsNone(number_value(value, 'x'))

    def test_number_value_is_not_limited_to_the_cvss_scale(self):
        # A number that is not a CVSS score (an EPSS value, a count) may be any finite number.
        from services.parsers.base import number_value
        for value, expected in ((11.0, 11.0), (-3, -3.0), ('250', 250.0), (0, 0.0), (7.5, 7.5), (None, None)):
            with self.subTest(value=value):
                self.assertEqual(number_value(value, 'x'), expected)

    def test_cvss_score_value_keeps_the_scale_and_drops_the_rest(self):
        from services.parsers.base import cvss_score_value
        for value, expected in ((0, 0.0), (0.0, 0.0), (7.5, 7.5), ('9.8', 9.8), (10, 10.0), (None, None)):
            with self.subTest(value=value):
                self.assertEqual(cvss_score_value(value, 'x'), expected)
        for value in (float('nan'), float('inf'), 11.0, 10.01, -0.1, 'NaN', 'abc', True, [7.5]):
            with self.subTest(value=value):
                self.assertIsNone(cvss_score_value(value, 'x'))

    def test_parsed_finding_cleans_a_score_a_parser_set_directly(self):
        from services.parsers.base import ParsedFinding
        for score in (float('nan'), float('inf'), float('-inf'), 11.0, -1.0, 10 ** 400):
            with self.subTest(score=score):
                finding = ParsedFinding(title='t', severity='High', description='d', cvssv3_score=score)
                self.assertIsNone(finding.cvssv3_score)
        for score in (0.0, 4.3, 10.0, None):
            with self.subTest(score=score):
                self.assertEqual(ParsedFinding(title='t', severity='High', description='d',
                                               cvssv3_score=score).cvssv3_score, score)


class TrivyTest(unittest.TestCase):

    def parse(self, raw):
        from services.parsers.trivy import TrivyParser
        return TrivyParser().parse(io.BytesIO(raw), 'trivy.json')

    def test_a_bad_score_stores_no_score_and_keeps_the_finding(self):
        for bad in BAD_SCORES:
            with self.subTest(score=bad):
                findings = self.parse(trivy_report(trivy_cvss(bad)))
                self.assertEqual(len(findings), 1)
                self.assertIsNone(findings[0].cvssv3_score)
                self.assertEqual((findings[0].cve, findings[0].severity), ('CVE-2026-11111', 'High'))

    def test_a_good_score_is_kept(self):
        for good, expected in (('7.5', 7.5), ('0', 0.0), ('10', 10.0), ('"9.1"', 9.1)):
            with self.subTest(score=good):
                findings = self.parse(trivy_report(trivy_cvss(good)))
                self.assertEqual(findings[0].cvssv3_score, expected)

    def test_a_bad_first_source_falls_through_to_the_next(self):
        findings = self.parse(trivy_report(trivy_cvss('NaN', '6.5')))
        self.assertEqual(findings[0].cvssv3_score, 6.5)

    def test_a_bad_score_makes_the_report_not_complete_and_a_good_one_does_not(self):
        from services.parsers.trivy import TrivyParser
        good = TrivyParser().parse_report(io.BytesIO(trivy_report(trivy_cvss('7.5'))), 'trivy.json')
        self.assertTrue(good.may_close_old)
        for bad in ('NaN', 'Infinity', '11.0'):
            with self.subTest(score=bad):
                result = TrivyParser().parse_report(io.BytesIO(trivy_report(trivy_cvss(bad))), 'trivy.json')
                self.assertEqual(len(result.findings), 1)
                self.assertIsNone(result.findings[0].cvssv3_score)
                self.assertFalse(result.may_close_old)

    def test_the_stored_cve_record_stays_valid_json_for_postgresql(self):
        findings = self.parse(trivy_report(trivy_cvss('NaN', '11.0')))
        json.dumps(findings[0].cve_record, allow_nan=False, default=str)

    def test_a_bad_score_does_not_move_the_finding_identity(self):
        bad = self.parse(trivy_report(trivy_cvss('NaN')))[0]
        none = self.parse(trivy_report('{}'))[0]
        self.assertEqual(bad.unique_id_from_tool, none.unique_id_from_tool)


class DependencyCheckTest(unittest.TestCase):

    def parse(self, raw, name):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        return DependencyCheckParser().parse(io.BytesIO(raw), name)

    def test_json_bad_score_is_dropped_and_the_finding_kept(self):
        for bad in ('NaN', 'Infinity', '1e999', '11.0'):
            with self.subTest(score=bad):
                findings = self.parse(dependency_check_json(bad), 'dc.json')
                self.assertEqual(len(findings), 1)
                self.assertIsNone(findings[0].cvssv3_score)

    def test_json_good_score_is_kept(self):
        self.assertEqual(self.parse(dependency_check_json('7.5'), 'dc.json')[0].cvssv3_score, 7.5)

    def test_xml_bad_score_is_dropped_and_the_finding_kept(self):
        for bad in ('NaN', 'Infinity', '1e999', '11.0'):
            with self.subTest(score=bad):
                findings = self.parse(dependency_check_xml(bad), 'dc.xml')
                self.assertEqual(len(findings), 1)
                self.assertIsNone(findings[0].cvssv3_score)

    def test_xml_good_score_is_kept(self):
        self.assertEqual(self.parse(dependency_check_xml('7.5'), 'dc.xml')[0].cvssv3_score, 7.5)

    # FREV-01 (review C2): a vulnerability scored only in CVSS 4.0 keeps that score; v3 still wins when present.
    @staticmethod
    def json_with(blocks: str) -> bytes:
        return ('{"dependencies": [{"fileName": "package-lock.json?/uri-js:4.4.1", "filePath": '
                '"/builds/grp/proj/package-lock.json?/uri-js:4.4.1", "vulnerabilities": [{"name": "CVE-2026-11111", '
                '"severity": "MEDIUM", "description": "d", %s}]}]}' % blocks).encode()

    def test_json_cvss_v4_only_is_read(self):
        raw = self.json_with('"cvssv4": {"baseScore": 6.9, "baseSeverity": "MEDIUM"}')
        finding = self.parse(raw, 'dc.json')[0]
        self.assertEqual(finding.cvssv3_score, 6.9)
        self.assertEqual(finding.severity, 'Medium')

    def test_json_cvss_v3_wins_over_v4(self):
        raw = self.json_with('"cvssv3": {"baseScore": 7.5}, "cvssv4": {"baseScore": 6.9}')
        self.assertEqual(self.parse(raw, 'dc.json')[0].cvssv3_score, 7.5)

    def test_json_no_cvss_at_all_stays_none(self):
        self.assertIsNone(self.parse(self.json_with('"cvssv2": {"score": 5.0}'), 'dc.json')[0].cvssv3_score)

    def test_json_unreadable_v4_is_dropped_and_the_finding_kept(self):
        for bad in ('"NaN"', '11.0'):
            with self.subTest(score=bad):
                findings = self.parse(self.json_with('"cvssv4": {"baseScore": %s}' % bad), 'dc.json')
                self.assertEqual(len(findings), 1)
                self.assertIsNone(findings[0].cvssv3_score)

    def test_json_v4_score_moves_no_identity_input(self):
        with_v4 = self.parse(self.json_with('"cvssv4": {"baseScore": 6.9}'), 'dc.json')[0]
        without = self.parse(self.json_with('"cvssv2": {"score": 5.0}'), 'dc.json')[0]
        self.assertEqual(with_v4.unique_id_from_tool, without.unique_id_from_tool)
        self.assertEqual(with_v4.title, without.title)
        self.assertEqual(with_v4.file_path, without.file_path)

    def test_xml_cvss_v4_only_is_read_and_v3_wins(self):
        raw = dependency_check_xml('7.5').decode()
        v4_only = raw.replace('<cvssV3><baseScore>7.5</baseScore><version>3.1</version></cvssV3>',
                              '<cvssV4><baseScore>6.9</baseScore><version>4.0</version></cvssV4>')
        self.assertNotEqual(v4_only, raw)
        self.assertEqual(self.parse(v4_only.encode(), 'dc.xml')[0].cvssv3_score, 6.9)
        both = raw.replace('</cvssV3>', '</cvssV3><cvssV4><baseScore>6.9</baseScore></cvssV4>')
        self.assertEqual(self.parse(both.encode(), 'dc.xml')[0].cvssv3_score, 7.5)

    def test_ci_checkout_prefix_is_shortened_for_display_only(self):
        # Review C1: the stored title, path and identity keep the runner prefix; the `ci_path` filter hides it.
        from utils.display_paths import ci_path
        finding = self.parse(self.json_with('"cvssv2": {"score": 5.0}'), 'dc.json')[0]
        self.assertTrue(finding.file_path.startswith('/builds/grp/proj/'))
        self.assertTrue(finding.unique_id_from_tool.startswith('/builds/grp/proj/'))
        self.assertEqual(ci_path(finding.file_path), 'package-lock.json?/uri-js:4.4.1')
        self.assertEqual(ci_path('/builds/grp/proj/package-lock.json?/uri-js:4.4.1 - CVE-2026-11111'),
                         'package-lock.json?/uri-js:4.4.1 - CVE-2026-11111')
        for untouched in ('src/app.py', '/app/lib-1.0.jar', 'x /builds/a/b/c', '/builds/only/one', '', None):
            self.assertEqual(ci_path(untouched), untouched)


class OtherParsersTest(unittest.TestCase):
    """A parser that reads the score with its own `float()` is covered by the ParsedFinding net."""

    def test_a_parsers_own_float_nan_is_cleaned(self):
        from services.parsers.base import ParsedFinding
        score = float('nan')       # what float('nan') in a parser's own try/except returns
        self.assertIsNone(ParsedFinding(title='t', severity='High', description='d', cvssv3_score=score).cvssv3_score)

    def test_npm_audit_nan_score_is_dropped_and_the_finding_kept(self):
        from services.parsers.npm_audit import NpmAuditParser
        report = ('{"auditReportVersion": 2, "vulnerabilities": {"lodash": {"name": "lodash", "severity": "high", '
                  '"isDirect": true, "via": [{"source": 1, "name": "lodash", "title": "Prototype Pollution", '
                  '"url": "https://github.com/advisories/GHSA-xxxx-xxxx-xxxx", "severity": "high", '
                  '"range": "<4.17.21", "cvss": {"score": NaN, "vectorString": "%s"}}], "effects": [], '
                  '"range": "<4.17.21", "nodes": ["node_modules/lodash"], "fixAvailable": true}}}' % V3_VECTOR)
        findings = NpmAuditParser().parse(io.BytesIO(report.encode()), 'npm-audit.json')
        self.assertEqual(len(findings), 1)
        self.assertIsNone(findings[0].cvssv3_score)


class UniversalV2Test(unittest.TestCase):
    """A number a user-defined (v2) parser reads is finite or absent, in every format, and the finding is kept."""

    @staticmethod
    def document(fmt):
        section = {
            'name': 'issues', 'scan_class': 'vulnerability',
            'fields': {'title': 'rule', 'severity': 'level', 'description': 'message',
                       'cvssv3_score': 'score', 'line': 'line', 'unique_id': 'rule'},
            'severity': {'mapping': {'high': 'High'}, 'unknown': 'Info'},
        }
        if fmt == 'json':
            section['findings_path'] = '$.issues[*]'
        elif fmt == 'xml':
            section['findings_path'] = './issue'
        return {'schema_version': 2, 'file_format': fmt, 'sections': [section], 'dedup_fields': ['unique_id_from_tool']}

    def run_json(self, score, line='3', document=None):
        raw = ('{"issues": [{"rule": "r1", "level": "high", "message": "m", "score": %s, "line": %s}]}'
               % (score, line)).encode()
        return run_definition(document or self.document('json'), raw, 'report.json')

    def test_a_json_score_that_is_not_finite_or_not_a_score_is_absent(self):
        for score in ('NaN', 'Infinity', '-Infinity', '1e999', '"NaN"', '"inf"', '"abc"', '11.0', '-1', 'true'):
            with self.subTest(score=score):
                run = self.run_json(score)
                self.assertEqual(len(run.findings), 1)
                self.assertIsNone(run.findings[0].cvssv3_score)

    def test_a_score_that_is_not_a_finite_number_is_noted(self):
        for score in ('NaN', 'Infinity', '1e999', '"abc"'):
            with self.subTest(score=score):
                self.assertIn('cvssv3_score: not a finite number (value left unread)', self.run_json(score).notes)

    def test_a_score_outside_the_scale_is_noted(self):
        for score in ('11.0', '-1', '10.1'):
            with self.subTest(score=score):
                self.assertIn('cvssv3_score: outside the 0 to 10 scale (value left unread)',
                              self.run_json(score).notes)

    def test_a_good_score_is_kept_and_not_noted(self):
        for score, expected in (('7.5', 7.5), ('"9.8"', 9.8), ('0', 0.0), ('10', 10.0)):
            with self.subTest(score=score):
                run = self.run_json(score)
                self.assertEqual(run.findings[0].cvssv3_score, expected)
                self.assertEqual(dict(run.notes), {})

    def test_an_absent_score_is_not_noted(self):
        for score in ('null', '""'):
            with self.subTest(score=score):
                self.assertEqual(dict(self.run_json(score).notes), {})

    def test_the_number_and_int_transforms_never_pass_a_non_finite_number(self):
        from services.parsers.universal_v2 import _TRANSFORMS
        for value in (float('nan'), float('inf'), float('-inf'), 'NaN', 'Infinity', '-inf', '1e999', 10 ** 400, True):
            with self.subTest(value=value):
                self.assertIsNone(_TRANSFORMS['number'](value, {}, {}))
                self.assertIsNone(_TRANSFORMS['int'](value, {}, {}))

    def test_a_score_after_the_number_transform_is_finite_too(self):
        document = self.document('json')
        document['sections'][0]['fields']['cvssv3_score'] = {'path': 'score', 'transforms': [{'op': 'number'}]}
        run = self.run_json('"NaN"', document=document)
        self.assertEqual(len(run.findings), 1)
        self.assertIsNone(run.findings[0].cvssv3_score)

    def test_xml_and_csv_scores_that_are_not_finite_are_absent(self):
        for text in ('NaN', 'Infinity', '-inf', '1e999', 'abc'):
            with self.subTest(text=text):
                xml = (f'<r><issue><rule>r1</rule><level>high</level><message>m</message><score>{text}</score>'
                       f'<line>3</line></issue></r>').encode()
                run = run_definition(self.document('xml'), xml, 'report.xml')
                self.assertEqual(len(run.findings), 1)
                self.assertIsNone(run.findings[0].cvssv3_score)
                self.assertEqual(run.findings[0].line, 3)
                report = f'rule,level,message,score,line\nr1,high,m,{text},3\n'.encode()
                run = run_definition(self.document('csv'), report, 'report.csv')
                self.assertEqual(len(run.findings), 1)
                self.assertIsNone(run.findings[0].cvssv3_score)
                self.assertEqual(run.findings[0].line, 3)

    def test_a_line_that_does_not_fit_the_column_is_absent_and_noted(self):
        for line in ('2147483648', '1e30', '"99999999999"', 'NaN', 'Infinity', '-5', '1' + '0' * 400):
            with self.subTest(line=line[:14]):
                run = self.run_json('5.0', line=line)
                self.assertEqual(len(run.findings), 1)
                self.assertIsNone(run.findings[0].line)
                self.assertTrue(any(n.startswith('line: ') for n in run.notes), dict(run.notes))
        self.assertEqual(self.run_json('5.0', line='2147483647').findings[0].line, 2147483647)
        self.assertEqual(self.run_json('5.0', line='0').findings[0].line, 0)

    def test_nothing_else_of_the_finding_moves(self):
        good, bad = self.run_json('7.5').findings[0], self.run_json('NaN', line='NaN').findings[0]
        for name in ('title', 'severity', 'description', 'unique_id_from_tool', 'file_path', 'cve', 'cwe'):
            self.assertEqual(getattr(good, name), getattr(bad, name), name)


if __name__ == '__main__':
    unittest.main()
