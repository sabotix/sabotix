"""PARSE-08, part 2: Gosec `#nosec`, Semgrep JSON `is_ignored` and Checkov `skipped_checks`
(plan: internal plan PARSE-08; user decision K2 = a).

These three parsers used to drop a result their tool had suppressed, so a finding that was open and then got a
`#nosec` / `nosemgrep` / `checkov:skip` later closed as "mitigated". They now emit the result with its suppression
(`ParsedFinding.suppression`, built by the SARIF rule), and the import that part 1 made for SARIF
(`services/scanner_suppression_service.py`) makes it a false positive with its reason and reopens it when a later
report no longer suppresses it.

The reports are real runs of the real tools (tests/fixtures/parsers/THIRD_PARTY.md, "Reports made by running the
tools"): public sample reports with a suppressed result do not exist for these three tools. Identity is state-free:
a suppressed result has the uid and hash it has when it is not suppressed, and nothing the three parsers produced
before has moved.
"""
import copy
import hashlib
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services.dedup_service import DedupService
from services.parsers import _predefined_parsers
from tests import parser_fixtures as fx
from tests import pg_support

GOSEC = 'Gosec Scanner'
SEMGREP = 'Semgrep JSON Report'
CHECKOV = 'Checkov Scan'

GOSEC_RUN = 'run-gosec-2.29.0-track-suppressions-exclude.json'
GOSEC_SHOW_IGNORED_RUN = 'run-gosec-2.29.0-show-ignored.json'
SEMGREP_RUN = 'run-semgrep-1.95.0-disable-nosem.json'
CHECKOV_RUN = 'run-checkov-3.3.21-skipped-checks.json'

STORE = '/src/reports/store.go'


def _doc(key, name):
    return json.loads(fx.read_fixture(key, name))


def _parse(key, doc):
    return _predefined_parsers()[key].parse_report(io.BytesIO(json.dumps(doc).encode()), 'report.json')


def _by_uid(result):
    return {f.unique_id_from_tool: f for f in result.findings}


def _suppressed(result):
    return {f.unique_id_from_tool: f.suppression for f in result.findings if f.suppression is not None}


def _identities(key, result):
    """uid -> (v2 hash, legacy hash): what dedup matches a finding on."""
    dedup = DedupService(None)
    fields = DedupService.HASH_FIELDS_PER_SCAN_TYPE[key]
    return {f.unique_id_from_tool: (dedup.compute_hash(f, key, fields=fields), dedup.compute_legacy_hash(f, key))
            for f in result.findings}


# The same report as its tool writes it when nothing is suppressed ("the twin"), and as the tool writes it when it
# leaves suppressed results out (what these parsers received before part 2).

def gosec_unsuppressed(doc):
    doc = copy.deepcopy(doc)
    for issue in doc['Issues']:
        issue['nosec'], issue['suppressions'] = False, None
    return doc


def gosec_without_suppressed(doc):
    doc = copy.deepcopy(doc)
    doc['Issues'] = [i for i in doc['Issues'] if not i.get('nosec') and not i.get('suppressions')]
    return doc


def semgrep_unsuppressed(doc):
    doc = copy.deepcopy(doc)
    for result in doc['results']:
        result['extra']['is_ignored'] = False
    return doc


def semgrep_without_suppressed(doc):
    doc = copy.deepcopy(doc)
    doc['results'] = [r for r in doc['results'] if r['extra'].get('is_ignored') is not True]
    return doc


def checkov_unsuppressed(doc):
    """Every skipped check fails: what the report says once the `checkov:skip` comments are gone."""
    doc = copy.deepcopy(doc)
    for report in doc:
        results = report['results']
        for check in results['skipped_checks']:
            check['check_result'] = {'result': 'FAILED'}
        results['failed_checks'] += results['skipped_checks']
        results['skipped_checks'] = []
    return doc


def checkov_without_suppressed(doc):
    doc = copy.deepcopy(doc)
    for report in doc:
        report['results']['skipped_checks'] = []
    return doc


# ---------------------------------------------------------------------------------------------------------------
# Identity: nothing the three parsers produced before has moved (pure)
# ---------------------------------------------------------------------------------------------------------------

#: (finding count, sha256 of the sorted "uid<TAB>hash<TAB>legacy hash" lines) of every fixture these parsers had
#: before part 2, taken from the tree at f19dc15 (the parsers as they were: suppressed results dropped). A red
#: test here means an identity moved; that is a decision to make on purpose, never a side effect. To take it again,
#: parse the fixtures on the old parsers and apply `_digest` to their findings.
BEFORE = {
    'Checkov Scan/empty-real-defectdojo-checkov-report-0-vuln.json':
        (0, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
    'Checkov Scan/empty.json':
        (0, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
    'Checkov Scan/empty_nothing_scanned.json':
        (0, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
    'Checkov Scan/findings.json':
        (4, 'bc5bb5cd9860b9fef4bf63a644bbb41c0fa83fb6de102b4ef6a542819e1b3768'),
    'Checkov Scan/findings_multi_framework.json':
        (4, '59acabfbe3e7e8699185623fd741152e522ab7bd7d829b8c68d23606d745002d'),
    'Checkov Scan/findings_parsing_errors.json':
        (1, 'd0e03bf5d7d2034f82ce9749fb52b57268eca9de22bdf7543470ecbf25bd59e4'),
    'Checkov Scan/real-defectdojo-checkov-report-multiple-check-type.json':
        (13, '2c56bc410a60d0f25bcdccd60121f08995bd6449a0210ae31950a62bca30d028'),
    'Checkov Scan/real-defectdojo-checkov-report-severity.json':
        (4, '94099761487565f0e4ea31fb7d5ce335cd3593dbd87a4633294c15930a5aba7d'),
    'Gosec Scanner/empty.json':
        (0, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
    'Gosec Scanner/findings.json':
        (4, '06cfc3f5069a466f1514fca6b438e762b9a79ef288b038fc721ce0b759d28913'),
    'Gosec Scanner/real-defectdojo-many-vulns.json':
        (28, '9f5847382b331346910865d93ca6b45ff64a18ee637f5dc0ed1d4e432dea66df'),
    'Semgrep JSON Report/empty.json':
        (0, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
    'Semgrep JSON Report/findings.json':
        (4, '186428fcb0091feb715a480843b5eaf693c5087c56d33f380b43590bec16bc8d'),
    'Semgrep JSON Report/real-defectdojo-high-medium-low-severities.json':
        (3, '060c14aba817e80743edc146705b2079628ebd7aceb50ce2ea5c5088bf042cb0'),
    'Semgrep JSON Report/real-defectdojo-many-vulns.json':
        (48, '133b6472273b94be6dab0e2b7b928c0812631c309bff0152df1e2f7b971c47a0'),
}


def _digest(key, findings):
    dedup = DedupService(None)
    fields = DedupService.HASH_FIELDS_PER_SCAN_TYPE[key]
    lines = sorted(f'{f.unique_id_from_tool}\t{dedup.compute_hash(f, key, fields=fields)}\t'
                   f'{dedup.compute_legacy_hash(f, key)}' for f in findings)
    return hashlib.sha256('\n'.join(lines).encode('utf-8')).hexdigest()


class IdentitiesUnchangedTest(unittest.TestCase):

    def test_every_fixture_the_parsers_had_before_identifies_what_it_did(self):
        for name, (count, digest) in BEFORE.items():
            key, filename = name.split('/', 1)
            with self.subTest(fixture=name):
                result = fx.parse_fixture(key, filename)
                open_rows = [f for f in result.findings if f.suppression is None]
                self.assertEqual((len(open_rows), _digest(key, open_rows)), (count, digest))

    def test_the_only_rows_part_two_added_are_suppressed_ones(self):
        """The one older fixture that holds a skipped check (Checkov findings.json) gained exactly that row."""
        for name in BEFORE:
            key, filename = name.split('/', 1)
            result = fx.parse_fixture(key, filename)
            added = [f for f in result.findings if f.suppression is not None]
            with self.subTest(fixture=name):
                if name == f'{CHECKOV}/findings.json':
                    self.assertEqual([f.unique_id_from_tool for f in added],
                                     ['CKV_AWS_144|/storage/main.tf|aws_s3_bucket.data'])
                else:
                    self.assertEqual(added, [])

    def test_a_suppressed_result_has_the_identity_it_has_when_it_is_not_suppressed(self):
        cases = (
            (GOSEC, GOSEC_RUN, gosec_unsuppressed),
            (GOSEC, GOSEC_SHOW_IGNORED_RUN, gosec_unsuppressed),
            (SEMGREP, SEMGREP_RUN, semgrep_unsuppressed),
            (CHECKOV, CHECKOV_RUN, checkov_unsuppressed),
        )
        for key, filename, twin in cases:
            doc = _doc(key, filename)
            suppressed, plain = _parse(key, doc), _parse(key, twin(doc))
            with self.subTest(fixture=filename):
                self.assertTrue(_suppressed(suppressed), 'the fixture must hold suppressed results')
                self.assertEqual(_suppressed(plain), {})
                self.assertEqual(_identities(key, suppressed), _identities(key, plain))
                # and nothing else about the open rows moved either
                for uid, finding in _by_uid(plain).items():
                    now = _by_uid(suppressed)[uid]
                    self.assertEqual((now.title, now.severity, now.file_path, now.line, now.cwe),
                                     (finding.title, finding.severity, finding.file_path, finding.line, finding.cwe))


# ---------------------------------------------------------------------------------------------------------------
# Gosec (pure)
# ---------------------------------------------------------------------------------------------------------------

class GosecReadingTest(unittest.TestCase):

    def test_track_suppressions_writes_kind_and_justification(self):
        result = _parse(GOSEC, _doc(GOSEC, GOSEC_RUN))
        self.assertIs(result.format_valid, True, result.diagnostics)
        self.assertEqual(len(result.findings), 8)
        suppressed = _suppressed(result)
        self.assertEqual(sorted(suppressed), [
            'G104|/src/reports/store.go|14', 'G104|/src/reports/store.go|31',
            'G304|/src/reports/store.go|19', 'G401|/src/reports/store.go|27'])
        for uid, suppression in suppressed.items():
            self.assertEqual((suppression['state'], suppression['statuses']), ('suppressed', ['none']), uid)
        by_uid = {uid: (s['kinds'], s['justification']) for uid, s in suppressed.items()}
        self.assertEqual(by_uid[f'G401|{STORE}|27'], (['inSource'], ''), '#nosec with no reason')
        self.assertEqual(by_uid[f'G304|{STORE}|19'],
                         (['inSource'], 'name is picked from a fixed list of template names'))
        self.assertEqual(by_uid[f'G104|{STORE}|14'], (['external'], 'Globally suppressed.'), 'an excluded rule')
        self.assertEqual(by_uid[f'G104|{STORE}|31'],
                         (['inSource', 'external'], 'best effort, the file may already be gone'),
                         'both: the first reason written')
        self.assertEqual(sorted(uid for uid, f in _by_uid(result).items() if f.suppression is None), [
            f'G101|{STORE}|10', f'G201|{STORE}|13', f'G304|{STORE}|23', f'G501|{STORE}|4'])

    def test_show_ignored_alone_writes_only_nosec_true(self):
        result = _parse(GOSEC, _doc(GOSEC, GOSEC_SHOW_IGNORED_RUN))
        self.assertEqual(len(result.findings), 8)
        suppressed = _suppressed(result)
        self.assertEqual(sorted(suppressed), [f'G104|{STORE}|31', f'G304|{STORE}|19', f'G401|{STORE}|27'])
        for uid, suppression in suppressed.items():
            self.assertEqual((suppression['state'], suppression['kinds'], suppression['justification']),
                             ('suppressed', ['inSource'], ''), uid)

    def test_a_report_made_without_either_flag_holds_nothing_to_read(self):
        """The default output leaves `#nosec` issues out: the parser can only report what is there."""
        doc = gosec_without_suppressed(_doc(GOSEC, GOSEC_RUN))
        result = _parse(GOSEC, doc)
        self.assertEqual((len(result.findings), _suppressed(result), result.diagnostics), (4, {}, []))

    def test_the_report_counts_its_suppressions(self):
        result = _parse(GOSEC, _doc(GOSEC, GOSEC_RUN))
        self.assertEqual(result.diagnostics,
                         ['4 gosec issues carry suppressions (#nosec annotations or rules excluded for the run)'])
        self.assertEqual(result.coverage['suppressions'], {'suppressed': 4})
        self.assertEqual(result.coverage['tool_name'], 'Gosec')
        self.assertIs(result.scan_complete, True, 'a note, not a doubt about the run')
        self.assertTrue(result.may_close_old)

    def test_no_note_without_suppressions(self):
        result = fx.parse_fixture(GOSEC, 'findings.json')
        self.assertEqual(result.diagnostics, [])
        self.assertNotIn('suppressions', result.coverage)

    def test_a_report_the_generated_ci_step_writes_is_read_as_suppressed(self):
        """PARSE-08-F2: the CIGEN Gosec recipe runs `gosec -track-suppressions -fmt=json` (no `-exclude`, so every
        suppression is a `#nosec` annotation: kind `inSource`).

        The only real sample is the 2.29.0 run above; the `Issues` shape did not change between 2.24.6 and 2.29.0
        (`issue/issue.go` at v2.24.6 has the same json tags: severity, confidence, cwe, rule_id, details, file, code,
        line, column, nosec, suppressions, autofix when set). This report is that sample with the `-exclude` effect
        taken out: the externally suppressed G104 issue on line 14 is dropped (without `-exclude=G104` it would be
        an open issue) and the issue that carried both kinds keeps `inSource` only.
        """
        from services import ci_recipes
        flags = ci_recipes.RECIPES['Gosec Scanner'].command.split()
        self.assertIn('-track-suppressions', flags)
        self.assertNotIn('-exclude', ' '.join(flags))

        doc = copy.deepcopy(_doc(GOSEC, GOSEC_RUN))
        issues = []
        for issue in doc['Issues']:
            kinds = [s['kind'] for s in issue['suppressions'] or []]
            if kinds == ['external']:
                continue
            issue['suppressions'] = [s for s in issue['suppressions'] or [] if s['kind'] == 'inSource'] or None
            issues.append(issue)
        doc['Issues'] = issues
        v2_24_keys = {'severity', 'confidence', 'cwe', 'rule_id', 'details', 'file', 'code', 'line', 'column',
                      'nosec', 'suppressions'}
        self.assertTrue(all(set(i) == v2_24_keys for i in issues), 'the 2.24.6 issue shape')

        result = _parse(GOSEC, doc)
        self.assertIs(result.format_valid, True, result.diagnostics)
        suppressed = _suppressed(result)
        self.assertEqual(sorted(suppressed), [f'G104|{STORE}|31', f'G304|{STORE}|19', f'G401|{STORE}|27'])
        for uid, suppression in suppressed.items():
            self.assertEqual((suppression['state'], suppression['kinds']), ('suppressed', ['inSource']), uid)
        self.assertEqual(suppressed[f'G304|{STORE}|19']['justification'],
                         'name is picked from a fixed list of template names')
        self.assertEqual(result.coverage['suppressions'], {'suppressed': 3})

    def test_a_suppression_gosec_did_not_write_as_a_list_of_objects_is_none(self):
        """The old reading dropped any truthy `suppressions`; an unreadable decision must not hide a finding."""
        for value in ('yes', {'kind': 'inSource'}, ['inSource'], [], [None], 0, False):
            doc = _doc(GOSEC, 'findings.json')
            doc['Issues'][0]['suppressions'] = value
            with self.subTest(value=value):
                result = _parse(GOSEC, doc)
                self.assertEqual(len(result.findings), 4)
                self.assertEqual(_suppressed(result), {})

    def test_nosec_false_with_no_list_is_open_and_nosec_must_be_exactly_true(self):
        for value in (False, None, 'true', 1):
            doc = _doc(GOSEC, 'findings.json')
            doc['Issues'][0]['nosec'] = value
            with self.subTest(nosec=value):
                self.assertEqual(_suppressed(_parse(GOSEC, doc)), {})

    def test_an_identity_that_is_suppressed_in_one_row_and_open_in_another_is_open(self):
        base = _doc(GOSEC, 'findings.json')
        open_row = copy.deepcopy(base['Issues'][0])
        suppressed_row = copy.deepcopy(open_row)
        suppressed_row.update(nosec=False, suppressions=[{'kind': 'inSource', 'justification': 'reviewed'}],
                              severity='HIGH', column='99')    # more severe, and first: must not become the row
        alone = _parse(GOSEC, dict(base, Issues=[open_row]))
        for rows in ((open_row, suppressed_row), (suppressed_row, open_row)):
            with self.subTest(first=rows[0] is open_row):
                merged = _parse(GOSEC, dict(base, Issues=list(rows)))
                self.assertEqual(len(merged.findings), 1)
                self.assertIsNone(merged.findings[0].suppression)
                self.assertEqual(merged.findings[0], alone.findings[0], 'exactly what the open row gave alone')

    def test_two_suppressed_rows_of_one_identity_are_one_suppressed_finding(self):
        base = _doc(GOSEC, 'findings.json')
        row = copy.deepcopy(base['Issues'][0])
        row['suppressions'] = [{'kind': 'inSource', 'justification': 'reviewed'}]
        twin = copy.deepcopy(row)
        twin['column'] = '77'
        result = _parse(GOSEC, dict(base, Issues=[row, twin]))
        self.assertEqual([f.suppression['state'] for f in result.findings], ['suppressed'])

    def test_row_order_does_not_change_what_is_suppressed(self):
        doc = _doc(GOSEC, GOSEC_RUN)
        reversed_doc = dict(doc, Issues=list(reversed(doc['Issues'])))
        self.assertEqual(_identities(GOSEC, _parse(GOSEC, doc)), _identities(GOSEC, _parse(GOSEC, reversed_doc)))
        self.assertEqual({u: s['kinds'] for u, s in _suppressed(_parse(GOSEC, doc)).items()},
                         {u: s['kinds'] for u, s in _suppressed(_parse(GOSEC, reversed_doc)).items()})


# ---------------------------------------------------------------------------------------------------------------
# Semgrep JSON (pure)
# ---------------------------------------------------------------------------------------------------------------

class SemgrepJsonReadingTest(unittest.TestCase):

    def test_disable_nosem_marks_ignored_matches(self):
        result = _parse(SEMGREP, _doc(SEMGREP, SEMGREP_RUN))
        self.assertIs(result.format_valid, True, result.diagnostics)
        self.assertEqual(len(result.findings), 4)
        by_line = {f.line: f for f in result.findings}
        self.assertEqual(sorted(line for line, f in by_line.items() if f.suppression is not None), [9, 14])
        for line in (9, 14):
            suppression = by_line[line].suppression
            self.assertEqual((suppression['state'], suppression['kinds'], suppression['justification']),
                             ('suppressed', ['inSource'], ''))
        # `# nosemgrep: some.other-rule` does not cover this rule: Semgrep left it unignored, so it is open.
        self.assertIsNone(by_line[18].suppression)
        self.assertIsNone(by_line[5].suppression)

    def test_the_report_counts_its_suppressions(self):
        result = _parse(SEMGREP, _doc(SEMGREP, SEMGREP_RUN))
        self.assertEqual(result.diagnostics, ['2 Semgrep results carry suppressions (nosemgrep, is_ignored)'])
        self.assertEqual(result.coverage['suppressions'], {'suppressed': 2})
        self.assertEqual(result.coverage['tool_name'], 'Semgrep')
        self.assertTrue(result.may_close_old)

    def test_a_default_report_holds_no_ignored_match(self):
        """`semgrep scan --json` leaves nosemgrep matches out (1.95.0 and 1.178.0): nothing to read."""
        result = _parse(SEMGREP, semgrep_without_suppressed(_doc(SEMGREP, SEMGREP_RUN)))
        self.assertEqual((len(result.findings), _suppressed(result), result.diagnostics), (2, {}, []))

    def test_a_report_without_the_key_is_all_open(self):
        """Semgrep 1.178.0 with --disable-nosem keeps the matches and writes no `is_ignored` at all."""
        doc = _doc(SEMGREP, SEMGREP_RUN)
        for result in doc['results']:
            del result['extra']['is_ignored']
        parsed = _parse(SEMGREP, doc)
        self.assertEqual((len(parsed.findings), _suppressed(parsed)), (4, {}))

    def test_only_a_real_true_is_ignored(self):
        for value in (False, None, 'true', 1, 'True', [True]):
            doc = _doc(SEMGREP, 'findings.json')
            doc['results'][0]['extra']['is_ignored'] = value
            with self.subTest(value=value):
                self.assertEqual(_suppressed(_parse(SEMGREP, doc)), {})

    def test_an_identity_that_is_ignored_in_one_match_and_open_in_another_is_open(self):
        base = _doc(SEMGREP, 'findings.json')
        first = copy.deepcopy(base['results'][0])
        ignored = copy.deepcopy(first)
        ignored['extra']['is_ignored'] = True
        ignored['extra']['severity'] = 'ERROR'      # as severe as it gets
        ignored['start']['col'] += 30
        first['extra']['severity'] = 'INFO'
        alone = _parse(SEMGREP, dict(base, results=[first]))
        for rows in ((first, ignored), (ignored, first)):
            with self.subTest(first_is_open=rows[0] is first):
                merged = _parse(SEMGREP, dict(base, results=list(rows)))
                self.assertEqual(len(merged.findings), 1)
                self.assertIsNone(merged.findings[0].suppression)
                self.assertEqual(merged.findings[0], alone.findings[0])

    def test_row_order_does_not_change_what_is_ignored(self):
        doc = _doc(SEMGREP, SEMGREP_RUN)
        reversed_doc = dict(doc, results=list(reversed(doc['results'])))
        self.assertEqual(_identities(SEMGREP, _parse(SEMGREP, doc)),
                         _identities(SEMGREP, _parse(SEMGREP, reversed_doc)))
        self.assertEqual(sorted(_suppressed(_parse(SEMGREP, doc))), sorted(_suppressed(_parse(SEMGREP, reversed_doc))))

    def test_a_nosemgrep_match_keeps_the_fingerprint_it_has_without_the_comment(self):
        """Checked with the tool (1.95.0): removing the comment from line 9 gave that match the same `_1` ordinal."""
        doc = _doc(SEMGREP, SEMGREP_RUN)
        fingerprints = {r['start']['line']: r['extra']['fingerprint'].rsplit('_', 1)[1] for r in doc['results']}
        self.assertEqual(fingerprints, {5: '0', 9: '1', 14: '2', 18: '3'})


# ---------------------------------------------------------------------------------------------------------------
# Checkov (pure)
# ---------------------------------------------------------------------------------------------------------------

def _skipped(check_id='CKV_AWS_18', resource='aws_s3_bucket.data', lines=(1, 5), comment='reviewed', **extra):
    check = {'check_id': check_id, 'check_name': f'{check_id} name', 'file_path': '/storage/main.tf',
             'file_line_range': list(lines), 'resource': resource, 'severity': None,
             'check_result': {'result': 'SKIPPED', 'suppress_comment': comment}}
    check.update(extra)
    return check


def _failed(check_id='CKV_AWS_18', resource='aws_s3_bucket.data', lines=(1, 5)):
    check = _skipped(check_id, resource, lines)
    check['check_result'] = {'result': 'FAILED'}
    return check


def _report(failed=(), skipped=(), check_type='terraform', summary=True):
    doc = {'check_type': check_type, 'results': {'failed_checks': list(failed), 'skipped_checks': list(skipped),
                                                 'passed_checks': []}}
    if summary:
        doc['summary'] = {'passed': 0, 'failed': len(failed), 'skipped': len(skipped), 'parsing_errors': 0,
                          'resource_count': 1, 'checkov_version': '3.3.21'}
    return doc


class CheckovReadingTest(unittest.TestCase):

    def test_skipped_checks_carry_their_comment_as_the_reason(self):
        result = _parse(CHECKOV, _doc(CHECKOV, CHECKOV_RUN))
        self.assertIs(result.format_valid, True, result.diagnostics)
        self.assertEqual(len(result.findings), 9)
        suppressed = _suppressed(result)
        self.assertEqual({uid: (s['kinds'], s['justification']) for uid, s in suppressed.items()}, {
            'CKV_AWS_18|/storage/main.tf|aws_s3_bucket.data':
                (['inSource'], 'Access logging is handled by the central log account'),
            'CKV_AWS_21|/storage/main.tf|aws_s3_bucket.data': (['inSource'], 'No comment provided'),
            'CKV_DOCKER_2|/app/Dockerfile|/app/Dockerfile.':
                (['inSource'], 'Healthcheck is provided by the orchestrator'),
        })
        for suppression in suppressed.values():
            self.assertEqual((suppression['state'], suppression['statuses']), ('suppressed', ['none']))
        self.assertEqual(sum(1 for f in result.findings if f.suppression is None), 6)

    def test_the_failed_checks_are_what_they_were(self):
        """The same report without its skipped checks gives the same failed findings, field by field."""
        doc = _doc(CHECKOV, CHECKOV_RUN)
        with_skips = [f for f in _parse(CHECKOV, doc).findings if f.suppression is None]
        without = _parse(CHECKOV, checkov_without_suppressed(doc)).findings
        self.assertEqual(with_skips, without)

    def test_the_report_counts_its_suppressions_and_its_failed_checks_separately(self):
        result = _parse(CHECKOV, _doc(CHECKOV, CHECKOV_RUN))
        self.assertEqual(result.diagnostics, ['3 Checkov checks carry suppressions (skipped_checks)'])
        self.assertEqual(result.coverage['suppressions'], {'suppressed': 3})
        self.assertEqual(result.coverage['failed_checks'], 6)
        self.assertEqual(result.coverage['tool_name'], 'Checkov')
        self.assertIs(result.scan_complete, True)
        self.assertTrue(result.may_close_old)

    def test_a_software_composition_suppression_is_external(self):
        """Checkov's own SARIF writer: `external` when the record has vulnerability_details, else `inSource`."""
        doc = _report(skipped=[_skipped(vulnerability_details={'id': 'CVE-2024-0001'}), _skipped('CKV_AWS_21')])
        by_uid = _suppressed(_parse(CHECKOV, doc))
        self.assertEqual(by_uid['CKV_AWS_18|/storage/main.tf|aws_s3_bucket.data']['kinds'], ['external'])
        self.assertEqual(by_uid['CKV_AWS_21|/storage/main.tf|aws_s3_bucket.data']['kinds'], ['inSource'])

    def test_a_skip_without_a_comment_field_has_no_justification(self):
        check = _skipped()
        del check['check_result']['suppress_comment']
        by_uid = _suppressed(_parse(CHECKOV, _report(skipped=[check])))
        self.assertEqual(next(iter(by_uid.values()))['justification'], '')

    def test_the_comment_is_one_line_and_at_most_a_thousand_characters(self):
        check = _skipped(comment='first line\nsecond line ' + 'x' * 5000)
        suppression = next(iter(_suppressed(_parse(CHECKOV, _report(skipped=[check]))).values()))
        self.assertTrue(suppression['justification'].startswith('first line second line x'))
        self.assertEqual(len(suppression['justification']), 1000)

    def test_a_skipped_check_reads_its_severity_as_a_failed_one_does(self):
        skipped = [_skipped('CKV_AWS_18'), _skipped('CKV_AWS_21', severity='HIGH'), _skipped('CKV_AWS_24', severity='')]
        severities = {f.unique_id_from_tool.split('|')[0]: f.severity
                      for f in _parse(CHECKOV, _report(skipped=skipped)).findings}
        self.assertEqual(severities, {'CKV_AWS_18': 'Medium', 'CKV_AWS_21': 'High', 'CKV_AWS_24': 'Medium'})

    def test_skipped_checks_do_not_change_the_no_severity_line(self):
        """That INFO line is about failed checks, and its number must stay what it was (2 here)."""
        with self.assertLogs('services.parsers.checkov', level='INFO') as logs:
            fx.parse_fixture(CHECKOV, 'findings.json')
        messages = [r.getMessage() for r in logs.records if 'failed checks' in r.getMessage()]
        self.assertEqual(len(messages), 1)
        self.assertIn('2 failed checks', messages[0])

    def test_entries_that_cannot_be_read_are_left_out_and_never_reject_the_report(self):
        good = _failed('CKV_AWS_24', 'aws_security_group.bastion', (1, 12))
        for bad in ('skipped', {'check_id': 'x'}, 7, None):
            doc = _report(failed=[good])
            doc['results']['skipped_checks'] = bad
            with self.subTest(skipped_checks=bad):
                result = _parse(CHECKOV, doc)
                self.assertIs(result.format_valid, True, result.diagnostics)
                self.assertEqual([f.unique_id_from_tool for f in result.findings],
                                 ['CKV_AWS_24|/storage/main.tf|aws_security_group.bastion'])
        doc = _report(failed=[good], skipped=['text', 5, None, {'check_name': 'no id'}, {'check_id': '  '}])
        result = _parse(CHECKOV, doc)
        self.assertIs(result.format_valid, True, result.diagnostics)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.diagnostics, [])

    def test_a_bare_summary_and_a_report_without_skips_are_unchanged(self):
        for name in ('empty.json', 'empty_nothing_scanned.json'):
            result = fx.parse_fixture(CHECKOV, name)
            self.assertEqual((result.findings, result.diagnostics.count('3 Checkov checks')), ([], 0), name)
        doc = _report(failed=[_failed()])
        del doc['results']['skipped_checks']
        self.assertEqual(len(_parse(CHECKOV, doc).findings), 1)

    # -- identity ---------------------------------------------------------------------------------------------

    def test_a_skipped_check_has_the_identity_it_has_when_it_fails(self):
        skipped, failed = _parse(CHECKOV, _report(skipped=[_skipped()])), _parse(CHECKOV, _report(failed=[_failed()]))
        self.assertEqual(_identities(CHECKOV, skipped), _identities(CHECKOV, failed))
        self.assertEqual(list(_by_uid(skipped)), ['CKV_AWS_18|/storage/main.tf|aws_s3_bucket.data'])

    def test_a_failed_check_keeps_its_identity_when_a_skipped_one_shares_its_check_and_resource(self):
        failed = _failed(lines=(20, 22))
        alone = _parse(CHECKOV, _report(failed=[failed]))
        mixed = _parse(CHECKOV, _report(failed=[failed], skipped=[_skipped(lines=(1, 5))]))
        failed_uid = 'CKV_AWS_18|/storage/main.tf|aws_s3_bucket.data'
        self.assertEqual(sorted(_by_uid(mixed)), [failed_uid, f'{failed_uid}|L1'])
        self.assertEqual(_by_uid(mixed)[failed_uid].suppression, None)
        self.assertEqual(_by_uid(mixed)[failed_uid], alone.findings[0])
        self.assertEqual(_identities(CHECKOV, alone)[failed_uid], _identities(CHECKOV, mixed)[failed_uid])

    def test_skipped_instances_of_one_check_are_told_apart_by_line_as_failed_ones_are(self):
        """A Dockerfile's RUN lines: one check, one resource, several rows."""
        rows = [('/app/Dockerfile.RUN', (4, 4)), ('/app/Dockerfile.RUN', (9, 9))]
        skipped = _parse(CHECKOV, _report(skipped=[_skipped('CKV_DOCKER_5', r, ln) for r, ln in rows],
                                          check_type='dockerfile'))
        failed = _parse(CHECKOV, _report(failed=[_failed('CKV_DOCKER_5', r, ln) for r, ln in rows],
                                         check_type='dockerfile'))
        self.assertEqual(sorted(_by_uid(skipped)), [
            'CKV_DOCKER_5|/storage/main.tf|/app/Dockerfile.RUN|L4',
            'CKV_DOCKER_5|/storage/main.tf|/app/Dockerfile.RUN|L9'])
        self.assertEqual(_identities(CHECKOV, skipped), _identities(CHECKOV, failed))

    def test_the_same_check_on_two_resources_is_two_skipped_findings(self):
        skipped = [_skipped(resource='aws_s3_bucket.data'), _skipped(resource='aws_s3_bucket.logs', lines=(7, 9))]
        self.assertEqual(sorted(_by_uid(_parse(CHECKOV, _report(skipped=skipped)))), [
            'CKV_AWS_18|/storage/main.tf|aws_s3_bucket.data', 'CKV_AWS_18|/storage/main.tf|aws_s3_bucket.logs'])

    def test_a_skipped_row_equal_to_a_failed_one_is_that_failed_finding(self):
        doc = _report(failed=[_failed()], skipped=[_skipped()])
        # Not reachable from a real run (a check either fails or is skipped), but the failed one must win.
        found = _parse(CHECKOV, doc).findings
        self.assertEqual(len(found), 2)
        self.assertEqual(sorted(f.suppression is None for f in found), [False, True])
        self.assertEqual(len({f.unique_id_from_tool for f in found}), 2)

    def test_skipped_rows_in_another_order_give_the_same_identities(self):
        doc = _doc(CHECKOV, CHECKOV_RUN)
        shuffled = copy.deepcopy(doc)
        for report in shuffled:
            report['results']['skipped_checks'].reverse()
        shuffled.reverse()
        self.assertEqual(_identities(CHECKOV, _parse(CHECKOV, doc)), _identities(CHECKOV, _parse(CHECKOV, shuffled)))
        self.assertEqual({u: s['justification'] for u, s in _suppressed(_parse(CHECKOV, doc)).items()},
                         {u: s['justification'] for u, s in _suppressed(_parse(CHECKOV, shuffled)).items()})


# ---------------------------------------------------------------------------------------------------------------
# Import (PostgreSQL): the shared path of part 1, for each of the three parsers
# ---------------------------------------------------------------------------------------------------------------

class _ImportCase:
    """One tool's import checks. A subclass names the scan type, its real run, how to write the report without the
    suppression, how to write it without the suppressed results, and what the import should say."""
    SCAN_TYPE = None
    FIXTURE = None
    TOOL = None
    TOTAL = 0
    #: uid -> (kinds text, reason text after "suppression (no status): ")
    REASONS = {}

    def unsuppressed(self, doc):
        raise NotImplementedError

    def without_suppressed(self, doc):
        raise NotImplementedError

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        self.build = 0
        self.doc = _doc(self.SCAN_TYPE, self.FIXTURE)

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def reimport(self, doc, **kwargs):
        from models import db
        from services.import_service import ImportService
        kwargs.setdefault('close_old_findings', True)
        # Same-day runs are ordered by their build id, as a CI pipeline sends it.
        self.build += 1
        kwargs.setdefault('build_id', str(self.build))
        return ImportService(db.session).reimport_scan(
            product_name='app', project_name='app', environment_name='main', scan_type=self.SCAN_TYPE,
            file_obj=io.BytesIO(json.dumps(doc).encode()), filename='report.json', **kwargs)

    def findings(self):
        from models import db, NativeFinding
        db.session.expire_all()
        return {f.unique_id_from_tool: f for f in db.session.query(NativeFinding).all()}

    def trace(self, finding):
        from models import db
        from models.native import NativeScannerSuppression
        return db.session.get(NativeScannerSuppression, finding.id)

    def bundles(self, finding):
        from models import db
        from services.finding_state_service import live_false_positive_bundles
        return live_false_positive_bundles(db.session, finding.id)

    def audit_actions(self, finding):
        from models import db
        from models.dashboard import AuditLog
        return [row.action for row in db.session.query(AuditLog).filter(
            AuditLog.target_type == 'finding', AuditLog.target_id == str(finding.id)).order_by(AuditLog.id)]

    def suppressed_uids(self):
        return sorted(self.REASONS)

    # -- the checks ---------------------------------------------------------------------------------------------

    def test_a_suppressed_result_imports_as_a_false_positive_with_its_reason(self):
        test_import = self.reimport(self.doc)
        found = self.findings()
        self.assertEqual(len(found), self.TOTAL)
        self.assertEqual(test_import.findings_new, self.TOTAL)
        self.assertIn(f'{len(self.REASONS)} ', test_import.diagnostics)
        self.assertIn('carry suppressions', test_import.diagnostics)
        for uid, finding in found.items():
            with self.subTest(uid=uid):
                if uid not in self.REASONS:
                    self.assertTrue(finding.active)
                    self.assertFalse(finding.false_p)
                    self.assertIsNone(self.trace(finding))
                    continue
                kinds, reason = self.REASONS[uid]
                self.assertTrue(finding.false_p)
                self.assertFalse(finding.active)
                bundles = self.bundles(finding)
                self.assertEqual(len(bundles), 1)
                self.assertTrue(bundles[0].name.startswith('Scanner suppression: '))
                self.assertEqual(bundles[0].justification,
                                 f'Imported as False Positive: {self.TOOL} {kinds} suppression (no status): {reason}')
                trace = self.trace(finding)
                self.assertEqual(trace.state, 'applied')
                self.assertEqual(trace.kinds, kinds.split('+'))
                self.assertIn('scanner_suppression_applied', self.audit_actions(finding))

    def test_the_actor_is_the_scanner_suppression_system_actor(self):
        self.reimport(self.doc)
        from models import db
        from models.native import NativeFindingLifecycleEvent
        found = self.findings()
        for uid in self.suppressed_uids():
            event = db.session.query(NativeFindingLifecycleEvent).filter_by(
                finding_id=found[uid].id, new_state='false_positive').one()
            self.assertEqual(event.actor_email, 'scanner-suppression@secops.local', uid)

    def test_the_same_report_again_changes_nothing(self):
        self.reimport(self.doc)
        first = self.findings()
        bundle_ids = {uid: [b.id for b in self.bundles(first[uid])] for uid in self.suppressed_uids()}
        again = self.reimport(self.doc)
        found = self.findings()
        self.assertEqual({u: f.id for u, f in found.items()}, {u: f.id for u, f in first.items()})
        for uid in self.suppressed_uids():
            self.assertTrue(found[uid].false_p, uid)
            self.assertEqual([b.id for b in self.bundles(found[uid])], bundle_ids[uid], uid)
            self.assertEqual(self.audit_actions(found[uid]).count('scanner_suppression_applied'), 1, uid)
        self.assertEqual((again.findings_new, again.findings_reactivated), (0, 0))

    def test_the_same_identity_without_the_suppression_reopens_the_same_finding(self):
        self.reimport(self.doc)
        before = self.findings()
        test_import = self.reimport(self.unsuppressed(self.doc))
        found = self.findings()
        self.assertEqual({u: (f.id, f.hash_code) for u, f in found.items()},
                         {u: (f.id, f.hash_code) for u, f in before.items()},
                         'the same findings, the same uid and hash: nothing was created or renamed')
        self.assertEqual(test_import.findings_new, 0)
        self.assertEqual(test_import.findings_reactivated, len(self.REASONS))
        for uid, finding in found.items():
            with self.subTest(uid=uid):
                self.assertTrue(finding.active)
                self.assertFalse(finding.false_p)
                self.assertEqual(self.bundles(finding), [])
                if uid in self.REASONS:
                    self.assertEqual(self.trace(finding).state, 'removed')
                    self.assertIn('scanner_suppression_removed', self.audit_actions(finding))
        # Suppressed again later: closed again, by the same path.
        self.reimport(self.doc)
        for uid in self.suppressed_uids():
            finding = self.findings()[uid]
            self.assertTrue(finding.false_p, uid)
            self.assertEqual(self.trace(finding).state, 'applied', uid)

    def test_an_open_finding_that_is_suppressed_later_becomes_a_false_positive(self):
        self.reimport(self.unsuppressed(self.doc))
        self.assertTrue(all(f.active for f in self.findings().values()))
        self.reimport(self.doc)
        found = self.findings()
        for uid in self.suppressed_uids():
            self.assertTrue(found[uid].false_p, uid)
        self.assertEqual(sum(1 for f in found.values() if f.active), self.TOTAL - len(self.REASONS))

    def test_a_finding_the_old_parser_had_closed_as_mitigated_comes_back_as_a_false_positive(self):
        """Before part 2 the tool's suppressed result was not imported, so close-old closed the finding as
        mitigated. Reported suppressed again, it is matched by its unchanged identity and made a false positive."""
        self.reimport(self.unsuppressed(self.doc))
        closed = self.reimport(self.without_suppressed(self.doc))
        found = self.findings()
        self.assertEqual(closed.findings_closed, len(self.REASONS))
        for uid in self.suppressed_uids():
            self.assertIsNotNone(found[uid].mitigated, uid)
        ids = {u: f.id for u, f in found.items()}
        self.reimport(self.doc)
        found = self.findings()
        self.assertEqual({u: f.id for u, f in found.items()}, ids, 'matched, not created again')
        for uid in self.suppressed_uids():
            with self.subTest(uid=uid):
                self.assertTrue(found[uid].false_p)
                self.assertFalse(found[uid].active)
                self.assertIsNone(found[uid].mitigated)
                self.assertEqual(self.trace(found[uid]).state, 'applied')

    def test_a_finding_closed_as_mitigated_that_arrives_suppressed_is_seen_not_reactivated(self):
        """Matched by its unchanged identity, reactivated by the loop so the suppression can close it, and closed as a
        false positive: the end state is the one above. It did not come back, so it is not counted as having."""
        from models import db
        from models.native import NativeFindingObservation
        from services.notification_service import NotificationService
        self.reimport(self.unsuppressed(self.doc))
        self.assertEqual(self.reimport(self.without_suppressed(self.doc)).findings_closed, len(self.REASONS))
        test_import = self.reimport(self.doc)
        found = self.findings()
        self.assertEqual((test_import.findings_new, test_import.findings_closed, test_import.findings_reactivated),
                         (0, 0, 0))
        self.assertEqual(test_import.findings_untouched, self.TOTAL)
        for uid in self.suppressed_uids():
            with self.subTest(uid=uid):
                self.assertTrue(found[uid].false_p)
                self.assertIsNone(found[uid].mitigated)
                outcome = db.session.query(NativeFindingObservation.outcome).filter_by(
                    test_import_id=test_import.id, finding_id=found[uid].id).scalar()
                self.assertIn(outcome, ('seen_unchanged', 'seen_updated'))
        self.assertEqual(NotificationService._observed_findings(db.session, test_import.id), ([], [], []))

    def test_close_old_is_unchanged(self):
        """Not reported is not "removed": a report that simply omits the suppressed results closes open findings
        only, and leaves the false positives this path made where they are."""
        self.reimport(self.doc)
        self.reimport(self.without_suppressed(self.doc))
        found = self.findings()
        for uid in self.suppressed_uids():
            self.assertTrue(found[uid].false_p, uid)
            self.assertEqual(self.trace(found[uid]).state, 'applied', uid)
        self.assertTrue(all(f.active for u, f in found.items() if u not in self.REASONS))

    def test_a_persons_false_positive_is_left_alone(self):
        from services.false_positive_service import mark_false_positive
        from utils.audit import system_actor
        self.reimport(self.unsuppressed(self.doc))
        uid = self.suppressed_uids()[0]
        finding = self.findings()[uid]
        mark_false_positive(finding.id, actor=system_actor('Reviewer'), actor_email='reviewer@example.test',
                            actor_name='Reviewer', justification='Test code only.')
        own_bundle = [b.id for b in self.bundles(finding)]
        self.reimport(self.doc)
        finding = self.findings()[uid]
        self.assertIsNone(self.trace(finding))
        self.assertEqual([b.id for b in self.bundles(finding)], own_bundle)
        self.reimport(self.unsuppressed(self.doc))
        self.assertTrue(self.findings()[uid].false_p, 'not this path to reopen')
        from models import db
        db.session.rollback()

    def test_a_finding_someone_reopened_is_not_closed_again(self):
        from models import db
        from services.finding_state_service import transition_finding_status
        from utils.audit import system_actor
        self.reimport(self.doc)
        uid = self.suppressed_uids()[0]
        finding = self.findings()[uid]
        ok, error = transition_finding_status(
            db.session, finding.id, 'false_p', False, actor=system_actor('Reviewer'),
            actor_email='reviewer@example.test', actor_name='Reviewer', reason='Not a real suppression.')
        self.assertTrue(ok, error)
        self.reimport(self.doc)
        finding = self.findings()[uid]
        self.assertTrue(finding.active)
        self.assertEqual(self.trace(finding).state, 'human_reopened')


class GosecImportTest(_ImportCase, unittest.TestCase):
    SCAN_TYPE = GOSEC
    FIXTURE = GOSEC_RUN
    TOOL = 'Gosec'
    TOTAL = 8
    REASONS = {
        f'G401|{STORE}|27': ('inSource', 'no justification given'),
        f'G304|{STORE}|19': ('inSource', 'name is picked from a fixed list of template names'),
        f'G104|{STORE}|31': ('inSource+external', 'best effort, the file may already be gone'),
        f'G104|{STORE}|14': ('external', 'Globally suppressed.'),
    }
    unsuppressed = staticmethod(gosec_unsuppressed)
    without_suppressed = staticmethod(gosec_without_suppressed)

    def test_show_ignored_alone_imports_the_same_way(self):
        doc = _doc(GOSEC, GOSEC_SHOW_IGNORED_RUN)
        self.reimport(doc)
        found = self.findings()
        self.assertEqual({u for u, f in found.items() if f.false_p},
                         {f'G401|{STORE}|27', f'G304|{STORE}|19', f'G104|{STORE}|31'})
        self.assertIn('Gosec inSource suppression (no status): no justification given',
                      self.bundles(found[f'G401|{STORE}|27'])[0].justification)


class SemgrepJsonImportTest(_ImportCase, unittest.TestCase):
    SCAN_TYPE = SEMGREP
    FIXTURE = SEMGREP_RUN
    TOOL = 'Semgrep'
    TOTAL = 4
    REASONS = {}     # the uids carry the tool's fingerprint; filled in setUp from the report

    unsuppressed = staticmethod(semgrep_unsuppressed)
    without_suppressed = staticmethod(semgrep_without_suppressed)

    def setUp(self):
        super().setUp()
        parsed = _parse(SEMGREP, self.doc)
        self.REASONS = {uid: ('inSource', 'no justification given') for uid in _suppressed(parsed)}
        self.assertEqual(len(self.REASONS), 2)


class CheckovImportTest(_ImportCase, unittest.TestCase):
    SCAN_TYPE = CHECKOV
    FIXTURE = CHECKOV_RUN
    TOOL = 'Checkov'
    TOTAL = 9
    REASONS = {
        'CKV_AWS_18|/storage/main.tf|aws_s3_bucket.data':
            ('inSource', 'Access logging is handled by the central log account'),
        'CKV_AWS_21|/storage/main.tf|aws_s3_bucket.data': ('inSource', 'No comment provided'),
        'CKV_DOCKER_2|/app/Dockerfile|/app/Dockerfile.': ('inSource', 'Healthcheck is provided by the orchestrator'),
    }
    unsuppressed = staticmethod(checkov_unsuppressed)
    without_suppressed = staticmethod(checkov_without_suppressed)

    def test_the_failed_checks_keep_their_findings_when_a_check_on_their_resource_is_skipped(self):
        """No failed finding is renamed or recreated by reading `skipped_checks`."""
        self.reimport(checkov_without_suppressed(self.doc))
        before = {u: f.id for u, f in self.findings().items()}
        self.reimport(self.doc)
        after = self.findings()
        for uid, finding_id in before.items():
            self.assertEqual(after[uid].id, finding_id, uid)
            self.assertTrue(after[uid].active, uid)


if __name__ == '__main__':
    unittest.main()
