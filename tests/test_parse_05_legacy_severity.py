"""PARSE-05 (GUARD-01) — the severity mapping of the parsers that predate `severity_words.py`.

Plan: internal plan PARSE-05.

Every value goes through `parse_report` on the smallest report the parser
accepts, so the field that is read is locked together with the mapping.

- `Known*` tests: what each parser reads today for every word its table holds
  (in three spellings) and for a missing field. They were written before the
  migration and pass against the old code: the tables restate today's
  behaviour, they do not introduce a new one.
- `Changed*` tests: the plan's C rows, and the words that are now counted and
  logged. They failed against the old code and pass after it.

Fortify is a named exception (`SEVERITY_EXCEPTIONS` in test_parser_contract.py):
its severity is Fortify's own Priority Order (impact x likelihood, user decision
2026-10-04, internal plan), with the old
InstanceSeverity thresholds as the fallback; `KnownFortify` locks both. Gitleaks and Trufflehog read no severity
word; their tests lock the rule they state instead.
"""
import io
import json
import logging
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import parser_fixtures as fx
from services.parsers import _predefined_parsers

_MISSING = object()


def _spellings(word):
    return sorted({word.lower(), word.upper(), word.capitalize()})


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(logging.WARNING)
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


class _ParserCase(unittest.TestCase):
    key = None
    #: The logger the parser's unrecognised-word WARNING goes to.
    log_name = 'services.parsers.severity_words'

    def parsed(self, payload, filename='report.json'):
        """(findings, WARNING messages) for one parsed report."""
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        handler = _Capture()
        log = logging.getLogger(self.log_name)
        log.addHandler(handler)
        try:
            result = _predefined_parsers()[self.key].parse_report(io.BytesIO(raw), filename)
        finally:
            log.removeHandler(handler)
        self.assertIsNot(result.format_valid, False, result.diagnostics)
        self.assertTrue(result.findings, 'the report produced no finding')
        return result.findings, handler.messages

    def read(self, payload, filename='report.json'):
        """(severities, WARNING messages) for one parsed report."""
        findings, messages = self.parsed(payload, filename)
        return [f.severity for f in findings], messages

    def assertReads(self, payload, expected, *, quiet=True):
        severities, messages = self.read(payload)
        self.assertEqual(severities, [expected])
        if quiet:
            self.assertEqual(messages, [], 'a word the table knows must not be logged')

    def assertCounted(self, payload, expected, word):
        """Read as `expected`, and the import's WARNING names `word`."""
        severities, messages = self.read(payload)
        self.assertEqual(severities, [expected])
        self.assertEqual(len(messages), 1, messages)
        self.assertIn('that no mapping recognises', messages[0])
        self.assertIn(repr(word) if word else '(empty)', messages[0])


# ---------------------------------------------------------------------------
# Trivy
# ---------------------------------------------------------------------------

_TRIVY_ITEMS = {
    'vulnerability': ('lang-pkgs', 'pip', 'Vulnerabilities',
                      {'VulnerabilityID': 'CVE-2024-0001', 'PkgName': 'examplelib', 'InstalledVersion': '1.0.0'}),
    'misconfig': ('config', 'dockerfile', 'Misconfigurations', {'ID': 'DS002', 'Title': 'Image user should not be root'}),
    'secret': ('secret', '', 'Secrets', {'RuleID': 'aws-access-key-id', 'Title': 'AWS Access Key ID', 'StartLine': 3}),
    'license': ('license', '', 'Licenses', {'Name': 'GPL-3.0', 'PkgName': 'examplelib'}),
}


def _trivy(kind, severity=_MISSING):
    result_class, result_type, array, item = _TRIVY_ITEMS[kind]
    item = dict(item)
    if severity is not _MISSING:
        item['Severity'] = severity
    result = {'Target': 'app/requirements.txt', 'Class': result_class, array: [item]}
    if result_type:
        result['Type'] = result_type
    return {'SchemaVersion': 2, 'ArtifactName': 'app', 'ArtifactType': 'filesystem', 'Results': [result]}


_TRIVY_TABLE = {'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low', 'info': 'Info',
                'unknown': 'Info', 'negligible': 'Info'}


class KnownTrivy(_ParserCase):
    key = 'Trivy Scan'

    def test_every_table_word_in_every_result_kind(self):
        for kind in _TRIVY_ITEMS:
            for word, expected in _TRIVY_TABLE.items():
                for spelling in _spellings(word):
                    with self.subTest(kind=kind, word=spelling):
                        self.assertReads(_trivy(kind, spelling), expected)

    def test_a_missing_field_is_info_except_for_a_secret(self):
        for kind, expected in (('vulnerability', 'Info'), ('misconfig', 'Info'), ('license', 'Info'),
                               ('secret', 'High')):
            with self.subTest(kind=kind):
                self.assertReads(_trivy(kind), expected)


class ChangedTrivy(_ParserCase):
    key = 'Trivy Scan'

    def test_c1_an_unrecognised_word_reads_as_a_missing_one_and_is_counted(self):
        # Was Medium: a guess the scanner never made.
        for kind in ('vulnerability', 'misconfig', 'license'):
            with self.subTest(kind=kind):
                self.assertCounted(_trivy(kind, 'SEVERE'), 'Info', 'severe')

    def test_c2_an_unrecognised_secret_word_takes_the_secret_default(self):
        self.assertCounted(_trivy('secret', 'SEVERE'), 'High', 'severe')

    def test_c3_a_null_or_empty_word_reads_as_a_missing_one_and_is_counted(self):
        for kind, expected in (('vulnerability', 'Info'), ('secret', 'High')):
            for value in (None, ''):
                with self.subTest(kind=kind, value=value):
                    self.assertCounted(_trivy(kind, value), expected, '')

    def test_c4_surrounding_space_does_not_change_the_word(self):
        self.assertReads(_trivy('vulnerability', ' HIGH '), 'High')

    def test_a_word_that_only_contains_negligible_is_now_counted(self):
        # Same severity as before (Info); what changes is that it is logged.
        self.assertCounted(_trivy('vulnerability', 'negligible_x'), 'Info', 'negligible_x')


# ---------------------------------------------------------------------------
# Snyk
# ---------------------------------------------------------------------------

def _snyk(severity=_MISSING):
    vuln = {'id': 'SNYK-JS-EXAMPLELIB-1000', 'packageName': 'examplelib', 'version': '1.0.0',
            'title': 'Prototype Pollution'}
    if severity is not _MISSING:
        vuln['severity'] = severity
    return {'ok': False, 'projectName': 'demo', 'packageManager': 'npm', 'displayTargetFile': 'package-lock.json',
            'vulnerabilities': [vuln]}


class KnownSnyk(_ParserCase):
    key = 'Snyk Scan'

    def test_every_table_word(self):
        for word, expected in (('critical', 'Critical'), ('high', 'High'), ('medium', 'Medium'), ('low', 'Low'),
                               ('info', 'Info')):
            for spelling in _spellings(word):
                with self.subTest(word=spelling):
                    self.assertReads(_snyk(spelling), expected)

    def test_a_missing_field_is_info(self):
        self.assertReads(_snyk(), 'Info')


class ChangedSnyk(_ParserCase):
    key = 'Snyk Scan'

    def test_c5_an_unrecognised_null_or_empty_word_is_info_and_counted(self):
        # Was Medium.
        for value, word in (('SEVERE', 'severe'), (None, ''), ('', '')):
            with self.subTest(value=value):
                self.assertCounted(_snyk(value), 'Info', word)

    def test_c4_surrounding_space_does_not_change_the_word(self):
        self.assertReads(_snyk(' high '), 'High')


# ---------------------------------------------------------------------------
# SARIF
# ---------------------------------------------------------------------------

def _sarif(level=_MISSING, default=_MISSING, problem=_MISSING, properties=_MISSING):
    rule = {'id': 'demo.rule'}
    if default is not _MISSING:
        rule['defaultConfiguration'] = {'level': default}
    if problem is not _MISSING:
        rule['properties'] = {'problem': {'severity': problem}}
    if properties is not _MISSING:
        rule['properties'] = properties
    result = {'ruleId': 'demo.rule', 'message': {'text': 'Something is wrong'},
              'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'src/app.py'},
                                                  'region': {'startLine': 7}}}]}
    if level is not _MISSING:
        result['level'] = level
    return {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'demo', 'rules': [rule]}},
                                          'results': [result]}]}


_SARIF_LEVELS = {'error': 'High', 'warning': 'Medium', 'note': 'Low', 'none': 'Info'}
_SARIF_PROBLEM = {'critical': 'Critical', 'error': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low',
                  'warning': 'Medium', 'recommendation': 'Medium'}


class KnownSarif(_ParserCase):
    key = 'SARIF'

    def test_every_level_on_the_result(self):
        for word, expected in _SARIF_LEVELS.items():
            for spelling in _spellings(word):
                with self.subTest(word=spelling):
                    self.assertReads(_sarif(level=spelling), expected)

    def test_every_level_as_the_rule_default(self):
        for word, expected in _SARIF_LEVELS.items():
            for spelling in _spellings(word):
                with self.subTest(word=spelling):
                    self.assertReads(_sarif(default=spelling), expected)

    def test_the_result_level_wins_over_the_rule_default(self):
        self.assertReads(_sarif(level='note', default='error'), 'Low')

    def test_every_problem_severity_when_no_level_is_given(self):
        for word, expected in _SARIF_PROBLEM.items():
            for spelling in _spellings(word):
                with self.subTest(word=spelling):
                    self.assertReads(_sarif(problem=spelling), expected)

    def test_nothing_at_all_is_the_spec_default_warning(self):
        # SARIF 2.1.0 §3.27.10: an absent level is "warning".
        self.assertReads(_sarif(), 'Medium')

    def test_an_unrecognised_level_falls_through_the_chain(self):
        # Severity as before; the word is logged (ChangedSarif).
        self.assertReads(_sarif(level='info', default='error'), 'High', quiet=False)
        self.assertReads(_sarif(level='info'), 'Medium', quiet=False)
        self.assertReads(_sarif(problem='urgent'), 'Medium', quiet=False)


class ChangedSarif(_ParserCase):
    key = 'SARIF'

    def test_an_unrecognised_level_is_counted(self):
        self.assertCounted(_sarif(level='info', default='error'), 'High', 'info')
        self.assertCounted(_sarif(problem='urgent'), 'Medium', 'urgent')

    def test_c4_surrounding_space_does_not_change_the_word(self):
        # Was Medium: " error " fell through to the spec default.
        self.assertReads(_sarif(level=' error '), 'High')

    def test_c7_a_problem_severity_of_the_wrong_type_no_longer_fails_the_import(self):
        # Was AttributeError, which the import answers with a 500.
        self.assertCounted(_sarif(problem=3), 'Medium', '3')
        # A `problem` that is not an object holds no severity word: nothing to count.
        self.assertReads(_sarif(properties={'problem': 'high'}), 'Medium')


# ---------------------------------------------------------------------------
# OSV-Scanner
# ---------------------------------------------------------------------------

def _osv(word=_MISSING, ecosystem_word=_MISSING, score=_MISSING):
    vuln = {'id': 'GHSA-aaaa-bbbb-cccc', 'summary': 'Path traversal in examplelib', 'details': 'Details.'}
    if word is not _MISSING:
        vuln['database_specific'] = {'severity': word}
    if ecosystem_word is not _MISSING:
        vuln['ecosystem_specific'] = {'severity': ecosystem_word}
    if score is not _MISSING:
        vuln['severity'] = [{'type': 'CVSS_V3', 'score': score}]
    return {'results': [{'source': {'path': '/src/requirements.txt', 'type': 'lockfile'},
                         'packages': [{'package': {'name': 'examplelib', 'version': '1.0.0', 'ecosystem': 'PyPI'},
                                       'vulnerabilities': [vuln]}]}]}


_OSV_TABLE = {'critical': 'Critical', 'high': 'High', 'moderate': 'Medium', 'medium': 'Medium', 'low': 'Low',
              'negligible': 'Low', 'informational': 'Info', 'info': 'Info'}


class KnownOsv(_ParserCase):
    key = 'OSV Scan'

    def test_every_table_word(self):
        for word, expected in _OSV_TABLE.items():
            for spelling in _spellings(word):
                with self.subTest(word=spelling):
                    self.assertReads(_osv(word=spelling), expected)

    def test_the_ecosystem_word_is_read_when_the_database_one_is_empty(self):
        self.assertReads(_osv(word='', ecosystem_word='HIGH'), 'High')
        self.assertReads(_osv(ecosystem_word='LOW'), 'Low')

    def test_a_numeric_score_rates_when_there_is_no_word(self):
        for score, expected in (('9.8', 'Critical'), ('9.0', 'Critical'), ('7.5', 'High'), ('4.0', 'Medium'),
                                ('3.9', 'Low'), ('0.1', 'Low')):
            with self.subTest(score=score):
                self.assertReads(_osv(score=score), expected)

    def test_no_word_and_no_usable_score_is_medium(self):
        for score in (_MISSING, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'nan', '-1', ''):
            with self.subTest(score=score):
                self.assertReads(_osv(score=score), 'Medium')

    def test_an_unrecognised_word_falls_back_like_a_missing_one(self):
        # Severity as before; the word is logged (ChangedOsv).
        self.assertReads(_osv(word='UNKNOWN'), 'Medium', quiet=False)
        self.assertReads(_osv(word='UNKNOWN', score='7.5'), 'High', quiet=False)


class ChangedOsv(_ParserCase):
    key = 'OSV Scan'

    def test_an_unrecognised_word_is_counted(self):
        self.assertCounted(_osv(word='UNKNOWN'), 'Medium', 'unknown')

    def test_c8_a_score_of_zero_is_info(self):
        # Was Medium. FIRST's scale: 0.0 is "None".
        self.assertReads(_osv(score='0.0'), 'Info')

    def test_c9_a_score_above_ten_is_no_score(self):
        # Was Critical. Out of range means no usable score, hence the default.
        self.assertReads(_osv(score='10.5'), 'Medium')


# ---------------------------------------------------------------------------
# CycloneDX
# ---------------------------------------------------------------------------

def _cyclonedx(ratings=_MISSING):
    vuln = {'id': 'CVE-2024-0001', 'affects': [{'ref': 'pkg:pypi/examplelib@1.0.0'}]}
    if ratings is not _MISSING:
        vuln['ratings'] = ratings
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.4',
            'components': [{'bom-ref': 'pkg:pypi/examplelib@1.0.0', 'name': 'examplelib', 'version': '1.0.0',
                            'purl': 'pkg:pypi/examplelib@1.0.0'}],
            'vulnerabilities': [vuln]}


class KnownCycloneDX(_ParserCase):
    key = 'CycloneDX SBOM'

    def test_every_table_word(self):
        for word, expected in (('critical', 'Critical'), ('high', 'High'), ('medium', 'Medium'), ('low', 'Low'),
                               ('info', 'Info'), ('none', 'Info'), ('unknown', 'Info')):
            for spelling in _spellings(word):
                with self.subTest(word=spelling):
                    self.assertReads(_cyclonedx([{'severity': spelling}]), expected)

    def test_no_rating_or_no_severity_is_info(self):
        for ratings in (_MISSING, [], [{'score': 7.5}]):
            with self.subTest(ratings=ratings):
                self.assertReads(_cyclonedx(ratings), 'Info')

    def test_only_the_first_rating_is_read(self):
        self.assertReads(_cyclonedx([{'severity': 'low'}, {'severity': 'critical'}]), 'Low')

    def test_an_unrecognised_word_is_info(self):
        self.assertReads(_cyclonedx([{'severity': 'severe'}]), 'Info', quiet=False)


class ChangedCycloneDX(_ParserCase):
    key = 'CycloneDX SBOM'

    def test_an_unrecognised_word_is_counted(self):
        self.assertCounted(_cyclonedx([{'severity': 'severe'}]), 'Info', 'severe')

    def test_c4_surrounding_space_does_not_change_the_word(self):
        # Was Info.
        self.assertReads(_cyclonedx([{'severity': ' high '}]), 'High')

    def test_c10_a_rating_that_is_not_an_object_no_longer_fails_the_import(self):
        # Was AttributeError, which the import answers with a 500.
        self.assertReads(_cyclonedx(['high']), 'Info')


# ---------------------------------------------------------------------------
# OWASP Dependency-Check (step 2, on top of BUG-06)
# ---------------------------------------------------------------------------

_DC_LOCK = '/src/package-lock.json?demo-lib:1.2.3'


def _dependency_check(severity=_MISSING):
    vuln = {'name': 'GHSA-aaaa-bbbb-cccc', 'description': 'd'}
    if severity is not _MISSING:
        vuln['severity'] = severity
    return {'reportSchema': '1.1', 'scanInfo': {'engineVersion': '12.1.0'}, 'projectInfo': {'name': 'demo'},
            'dependencies': [{'fileName': 'demo-lib:1.2.3', 'filePath': _DC_LOCK,
                              'packages': [{'id': 'pkg:npm/demo-lib@1.2.3'}], 'vulnerabilities': [vuln]}]}


def _dependency_check_xml(severity):
    return ('<analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.4.0.xsd">'
            '<dependencies><dependency><fileName>demo-lib:1.2.3</fileName>'
            f'<filePath>{_DC_LOCK}</filePath>'
            '<identifiers><package><id>pkg:npm/demo-lib@1.2.3</id></package></identifiers>'
            '<vulnerabilities><vulnerability><name>GHSA-aaaa-bbbb-cccc</name>'
            f'<severity>{severity}</severity><description>d</description></vulnerability>'
            '</vulnerabilities></dependency></dependencies></analysis>').encode()


_DC_TABLE = {'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'moderate': 'Medium', 'low': 'Low',
             'info': 'Info', 'informational': 'Info', 'none': 'Info'}


class KnownDependencyCheck(_ParserCase):
    """Today's mapping is BUG-06's (dd3a79b): these tests lock it, not the one before."""
    key = 'Dependency Check Scan'
    log_name = 'services.parsers.owasp_dep_check'

    def test_every_table_word_in_json_and_xml(self):
        for word, expected in _DC_TABLE.items():
            for spelling in _spellings(word) + [f' {word} ']:
                for shape, payload in (('json', _dependency_check(spelling)), ('xml', _dependency_check_xml(spelling))):
                    with self.subTest(word=spelling, shape=shape):
                        self.assertReads(payload, expected)

    def test_a_missing_field_is_info(self):
        self.assertReads(_dependency_check(), 'Info')

    def test_an_unrecognised_word_is_info_and_logged_by_the_parser(self):
        severities, messages = self.read(_dependency_check('SEVERE'))
        self.assertEqual(severities, ['Info'])
        self.assertEqual(len(messages), 1, messages)
        self.assertIn('that no mapping recognises', messages[0])
        self.assertIn("'severe': 1", messages[0])

    def test_the_mapping_before_bug06_is_still_recorded_for_the_import(self):
        # BUG-06's note ("earlier imports misread as ...") reads this; PARSE-05 keeps it.
        findings, _ = self.parsed(_dependency_check('moderate'))
        self.assertEqual((findings[0].severity, findings[0].previous_mapping_severity), ('Medium', 'Info'))
        findings, _ = self.parsed(_dependency_check('HIGH'))
        self.assertEqual((findings[0].severity, findings[0].previous_mapping_severity), ('High', ''))


class ChangedDependencyCheck(_ParserCase):
    key = 'Dependency Check Scan'
    log_name = 'services.parsers.owasp_dep_check'

    #: C11: a word outside the table that merely contains a severity word. BUG-06
    #: still matched these by substring; the second value is what the mapping
    #: before BUG-06 stored, so a reimport notes the change as our correction.
    C11 = (('HIGHEST', 'highest', 'High'), ('medium-high', 'medium-high', 'High'),
           ('critical (9.8)', 'critical (9.8)', 'Critical'), ('lower', 'lower', 'Low'),
           ('moderately', 'moderately', ''))

    def test_c11_a_word_that_only_contains_a_severity_is_info_and_counted(self):
        for value, word, previous in self.C11:
            with self.subTest(value=value):
                findings, messages = self.parsed(_dependency_check(value))
                self.assertEqual(findings[0].severity, 'Info')
                self.assertEqual(findings[0].previous_mapping_severity, previous)
                self.assertEqual(len(messages), 1, messages)
                self.assertIn(f'{word!r}: 1', messages[0])

    def test_c11_in_the_xml_report_too(self):
        self.assertCounted(_dependency_check_xml('HIGHEST'), 'Info', 'highest')

    def test_a_null_severity_is_counted_as_the_empty_word(self):
        # BUG-06 read str(None) as "none", an informational word, and so said nothing.
        severities, messages = self.read(_dependency_check(None))
        self.assertEqual(severities, ['Info'])
        self.assertEqual(len(messages), 1, messages)
        self.assertIn("'': 1", messages[0])


# ---------------------------------------------------------------------------
# Fortify: named exception, the Fortify Priority Order (user decision K1, 2026-10-04)
# ---------------------------------------------------------------------------

def _fvdl(instance=_MISSING, default='4.0', *, impact=_MISSING, accuracy=_MISSING, probability=_MISSING,
          confidence='5.0'):
    """One finding. Rule metadata (Impact, Accuracy, Probability) is written only for the values given."""
    instance_xml = '' if instance is _MISSING else f'<InstanceSeverity>{instance}</InstanceSeverity>'
    default_xml = '' if default is _MISSING else f'<DefaultSeverity>{default}</DefaultSeverity>'
    confidence_xml = '' if confidence is _MISSING else f'<Confidence>{confidence}</Confidence>'
    groups = ''.join(f'<Group name="{name}">{value}</Group>'
                     for name, value in (('Impact', impact), ('Accuracy', accuracy), ('Probability', probability))
                     if value is not _MISSING)
    rule_xml = (f'<EngineData><RuleInfo><Rule id="00000000-0000-0000-0000-00000000c001"><MetaInfo>{groups}'
                f'</MetaInfo></Rule></RuleInfo></EngineData>' if groups else '')
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<FVDL xmlns="xmlns://www.fortifysoftware.com/schema/fvdl" version="1.26">
  <Build><BuildID>demo-app</BuildID><SourceBasePath>/src</SourceBasePath></Build>
  <Vulnerabilities>
    <Vulnerability>
      <ClassInfo>
        <ClassID>00000000-0000-0000-0000-00000000c001</ClassID>
        <Kingdom>Input Validation and Representation</Kingdom>
        <Type>SQL Injection</Type>
        <AnalyzerName>dataflow</AnalyzerName>
        {default_xml}
      </ClassInfo>
      <InstanceInfo>
        <InstanceID>00000000000000000000000000000A01</InstanceID>
        {instance_xml}
        {confidence_xml}
      </InstanceInfo>
      <AnalysisInfo><Unified><Trace><Primary><Entry><Node>
        <SourceLocation path="src/main/java/demo/UserDao.java" line="55" colStart="0" colEnd="0"/>
      </Node></Entry></Primary></Trace></Unified></AnalysisInfo>
    </Vulnerability>
  </Vulnerabilities>
  {rule_xml}
</FVDL>""".encode()


def _priority_fvdl(impact, accuracy, confidence, probability, instance='4.0'):
    return _fvdl(instance, impact=impact, accuracy=accuracy, confidence=confidence, probability=probability)


class KnownFortify(_ParserCase):
    """The severity is Fortify's own Priority Order; the old InstanceSeverity thresholds are only the fallback."""
    key = 'Fortify Scan'

    def evidence(self, payload):
        findings, _messages = self.parsed(payload, 'audit.fvdl')
        return findings[0].scanner_evidence['fortify']

    def diagnostics(self, payload):
        result = _predefined_parsers()[self.key].parse_report(io.BytesIO(payload), 'audit.fvdl')
        return result.diagnostics

    def test_the_guide_examples(self):
        # AWB User Guide 25.2.0 p. 141 / 25.4.0 "Estimating impact and likelihood": Impact, Accuracy, Confidence,
        # Probability. The guide's own table calls the fourth row (Persistent XSS 5/5/1/5) Medium, but its likelihood
        # is (5 x 1 x 5) / 25 = 1 with Impact 5, which the guide's folder table (p. 41) files under High: impact >= 2.5,
        # likelihood < 2.5. The formula and the folder table are what the user decided (K1); the row's label
        # contradicts both, so it is locked as High here (see the plan's progress notes).
        for inputs, likelihood, expected in (
                (('4', '5', '5', '3'), 3.0, 'Critical'),     # Race Condition: Singleton Member Field
                (('2', '1', '5', '2'), 0.4, 'Low'),          # Cross-Site Request Forgery
                (('5', '5', '5', '5'), 5.0, 'Critical'),     # Cross-Site Scripting: Reflected
                (('5', '5', '1', '5'), 1.0, 'High')):        # Cross-Site Scripting: Persistent (guide: "Medium")
            with self.subTest(inputs=inputs):
                self.assertReads(_priority_fvdl(*inputs), expected)
                self.assertEqual(self.evidence(_priority_fvdl(*inputs))['likelihood'], likelihood)

    def test_the_pure_function_matches_the_folder_table(self):
        from services.parsers.fortify import fortify_priority
        self.assertEqual(fortify_priority('4.0', '5.0', '5.0', '3.0'), ('Critical', 3.0))
        self.assertEqual(fortify_priority(4.0, 1.0, 5.0, 3.0), ('High', 0.6))
        self.assertEqual(fortify_priority(2.0, 4.0, 5.0, 5.0), ('Medium', 4.0))
        self.assertEqual(fortify_priority(2.0, 4.0, 5.0, 2.1), ('Low', 1.68))
        for missing in ((None, 5, 5, 5), (5, None, 5, 5), (5, 5, None, 5), (5, 5, 5, None), (5, '', 5, 5)):
            with self.subTest(inputs=missing):
                self.assertIsNone(fortify_priority(*missing))

    def test_the_2_5_boundary_is_high(self):
        # "high values ... at 2.5 and above [2.5, 5.0] and low values as those below 2.5 (0, 2.5)".
        from services.parsers.fortify import fortify_priority
        self.assertEqual(fortify_priority(2.5, 2.5, 5.0, 5.0), ('Critical', 2.5))
        self.assertEqual(fortify_priority(2.49, 2.5, 5.0, 5.0), ('Medium', 2.5))
        self.assertEqual(fortify_priority(2.5, 2.49, 5.0, 5.0), ('High', 2.49))
        self.assertEqual(fortify_priority(2.4, 2.4, 5.0, 5.0), ('Low', 2.4))
        self.assertEqual(fortify_priority(3.0, 2.5, 5.0, 25.0), ('Critical', 2.5))   # Probability 25 is held at 5.0
        self.assertReads(_priority_fvdl('2.5', '2.5', '5.0', '5.0'), 'Critical')

    def test_inputs_are_held_to_fortifys_range(self):
        from services.parsers.fortify import fortify_priority
        self.assertEqual(fortify_priority(9.0, 9.0, 9.0, 9.0), ('Critical', 5.0))
        self.assertEqual(fortify_priority(0.0, 0.0, 5.0, 5.0), ('Low', 0.1))
        self.assertEqual(fortify_priority(-1, 5.0, 5.0, 5.0), ('Medium', 5.0))

    def test_low_is_low_not_info(self):
        # K4: Fortify Low is a security finding; Info is left for a severity that cannot be read.
        self.assertReads(_priority_fvdl('1.0', '1.0', '1.0', '1.0', instance='0.5'), 'Low')

    def test_the_priority_wins_over_instance_severity(self):
        self.assertReads(_priority_fvdl('4.0', '1.0', '5.0', '3.0', instance='4.0'), 'High')    # Access Control
        self.assertReads(_priority_fvdl('2.0', '4.0', '5.0', '2.1', instance='2.0'), 'Low')     # Info Leak
        self.assertReads(_priority_fvdl('2.0', '5.0', '5.0', '5.0', instance='3.0'), 'Medium')  # Ext. Link
        self.assertReads(_priority_fvdl('5.0', '5.0', '5.0', '5.0', instance='NaN'), 'Critical')

    def test_the_evidence_names_every_input(self):
        self.assertEqual(self.evidence(_priority_fvdl('4.0', '1.0', '4.8', '3.0', instance='4.0')), {
            'v': 1, 'source': 'priority_order', 'priority': 'High',
            'impact': 4.0, 'accuracy': 1.0, 'confidence': 4.8, 'probability': 3.0, 'likelihood': 0.576,
            'instance_severity': 4.0, 'instance_severity_rating': 'Critical'})

    def test_missing_rule_metadata_falls_back_to_the_instance_severity_thresholds(self):
        for value, expected in (('5.0', 'Critical'), ('4.0', 'Critical'), ('3.9', 'High'), ('3.0', 'High'),
                                ('2.0', 'Medium'), ('1.9', 'Low'), ('1.0', 'Low'), ('0.5', 'Info'),
                                ('-1', 'Info'), ('NaN', 'Info'), ('inf', 'Critical')):
            with self.subTest(value=value):
                self.assertReads(_fvdl(value), expected)
        self.assertEqual(self.evidence(_fvdl('4.0')), {
            'v': 1, 'source': 'instance_severity_fallback', 'priority': None,
            'impact': None, 'accuracy': None, 'confidence': 5.0, 'probability': None, 'likelihood': None,
            'instance_severity': 4.0, 'instance_severity_rating': 'Critical',
            'missing': ['impact', 'accuracy', 'probability']})
        self.assertEqual(self.diagnostics(_fvdl('4.0')), [])

    def test_one_missing_input_is_enough_to_fall_back(self):
        for name in ('impact', 'accuracy', 'probability', 'confidence'):
            inputs = dict(impact='5.0', accuracy='5.0', probability='5.0', confidence='5.0')
            inputs[name] = _MISSING
            with self.subTest(missing=name):
                payload = _fvdl('3.0', **inputs)
                self.assertReads(payload, 'High')
                self.assertEqual(self.evidence(payload)['missing'], [name])

    def test_nan_and_unreadable_inputs_fall_back_and_are_said_once(self):
        for bad in ('NaN', 'inf', 'high'):
            with self.subTest(value=bad):
                payload = _fvdl('3.0', impact='5.0', accuracy=bad, probability='5.0')
                self.assertReads(payload, 'High')
                evidence = self.evidence(payload)
                self.assertEqual((evidence['source'], evidence['accuracy'], evidence['missing']),
                                 ('instance_severity_fallback', None, ['accuracy']))
                diagnostics = self.diagnostics(payload)
                self.assertEqual(len(diagnostics), 1, diagnostics)
                self.assertIn('1 Fortify finding carries an Impact, Accuracy, Confidence or Probability', diagnostics[0])
        # NaN everywhere: no priority, no number; Info, and the evidence stays valid JSON (no NaN reaches JSONB).
        payload = _fvdl('NaN', impact='NaN', accuracy='NaN', probability='NaN', confidence='NaN')
        self.assertReads(payload, 'Info')
        json.dumps(self.evidence(payload), allow_nan=False)

    def test_the_default_severity_stands_in_for_a_missing_instance_severity(self):
        self.assertReads(_fvdl(default='3.0'), 'High')
        self.assertReads(_fvdl(default=_MISSING), 'Info')
        self.assertEqual(self.diagnostics(_fvdl(default=_MISSING)), [])

    def test_a_word_is_no_longer_read(self):
        # The substring match (PARSE-05 removed it elsewhere) is gone: a word is not a Fortify value. No real FVDL
        # carries one (7 files, 2026-10-04); it reads as Info and the import is told.
        for value in ('High', 'Very High', 'critical', 'bogus'):
            with self.subTest(value=value):
                self.assertReads(_fvdl(value), 'Info')
                diagnostics = self.diagnostics(_fvdl(value))
                self.assertEqual(len(diagnostics), 1, diagnostics)
                self.assertIn('1 Fortify finding carries an InstanceSeverity that is not a number', diagnostics[0])
        self.assertReads(_priority_fvdl('5.0', '5.0', '5.0', '5.0', instance='High'), 'Critical')


# ---------------------------------------------------------------------------
# Gitleaks and Trufflehog: no severity word, one stated rule
# ---------------------------------------------------------------------------

class KnownSecrets(_ParserCase):

    def test_gitleaks_rates_by_rule_and_never_critical(self):
        # FREV-01 (owner decision K1): generic-api-key is Medium, every other rule High; Gitleaks verifies nothing.
        for filename in fx.fixture_files('Gitleaks Scan'):
            if fx.is_empty_fixture(filename):
                continue
            with self.subTest(fixture=filename):
                findings = fx.parse_fixture('Gitleaks Scan', filename).findings
                self.assertTrue(findings)
                for f in findings:
                    rule = f.unique_id_from_tool.split('|')[0]
                    self.assertEqual(f.severity, 'Medium' if rule == 'generic-api-key' else 'High', rule)

    def test_trufflehog_rates_by_verification(self):
        self.key = 'Trufflehog Scan'
        for verified, expected in ((True, 'Critical'), (False, 'High')):
            line = {'SourceMetadata': {'Data': {'Filesystem': {'file': 'keys/github.txt', 'line': 4}}},
                    'SourceID': 1, 'SourceType': 15, 'SourceName': 'trufflehog - filesystem',
                    'DetectorType': 8, 'DetectorName': 'Github', 'DecoderName': 'PLAIN', 'Verified': verified,
                    'Raw': 'ghp_exampleexampleexampleexample0000', 'Redacted': '', 'ExtraData': None}
            with self.subTest(verified=verified):
                self.assertReads((json.dumps(line) + '\n').encode(), expected)


if __name__ == '__main__':
    unittest.main()
