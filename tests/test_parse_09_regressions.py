"""PARSE-09 regressions. Part 0: a report `parse` cannot read is never a complete clean scan. Part 1 (from
`WrongTypesAreReadAsAbsentTest` on): a value of the wrong type is never a 500, the slow patterns are linear, and an
FPR is read within size limits. Part 2 (from `WithoutBomTest` on): a UTF-8 byte order mark is ignored, an FPR's
unreadable source index is said so, a bare FVDL is read by both steps the way it declares, and two more slow
patterns are linear.

Plan: internal plan PARSE-09, "Parça 0".

Before part 0, `describe_report` read CycloneDX and Gitleaks reports through the tolerant reader
(`base.read_text`, errors='replace') while `parse` decoded the same bytes strictly, swallowed the
UnicodeDecodeError and returned []. One invalid UTF-8 byte inside a string therefore read as "valid,
complete, no findings", and a reimport with close_old_findings closed every open finding in the stream.
Trufflehog lost its findings the same way (it never closes). Fortify's bare-FVDL path had the same shape:
`parse` re-decoded a non-UTF-8 FVDL and swallowed the XML error it caused.

What these tests hold (decision K3 (c)):
- `parse` reads a report through the same loader as `describe_report`. A byte sequence that is not UTF-8
  reads as U+FFFD, and the findings are imported.
- A report in which the decoder replaced bytes is not complete: it adds findings but closes none. A U+FFFD
  the tool wrote itself (valid UTF-8) is not a replaced byte.
- What the loader cannot read, `describe_report` calls format-invalid and `parse` refuses with
  `ParseError`; the two never disagree. A CycloneDX `vulnerabilities` entry that is not an object is such
  a report.

Import tests use the database (`pg_support`); the rest is pure.
"""
import html
import io
import json
import os
import random
import re
import sys
import time
import types
import unittest
import zipfile
from dataclasses import asdict
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import parser_fixtures as fx
from tests import parser_identity_lock as identity_lock
from tests.parser_fuzz import LEGACY_KEYS, _Doc, _patch_central_sizes, fixture_format, path_text
from services.parsers import ParseError, _predefined_parsers
from services.parsers import fortify, owasp_dep_check, sarif
from services.parsers.base import BaseScanParser, ReadProblems, undecodable_diagnostic
from services.parsers.cyclonedx import CycloneDXParser
from services.parsers.fortify import FortifyParser
from services.parsers.osv import OSVParser
from services.parsers.secrets import GitleaksParser, TrufflehogParser

#: One byte that is never valid UTF-8.
BAD = b'\xff'
#: U+FFFD as a tool writes it: valid UTF-8, or the JSON escape. Text, not a decoding error.
REPLACEMENT = '\N{REPLACEMENT CHARACTER}'
TOOL_WRITTEN = {'UTF-8': REPLACEMENT.encode('utf-8'), 'JSON escape': b'\\u' + b'fffd'}

CYCLONEDX, GITLEAKS, TRUFFLEHOG = 'CycloneDX SBOM', 'Gitleaks Scan', 'Trufflehog Scan'
PARSERS = {CYCLONEDX: CycloneDXParser, GITLEAKS: GitleaksParser, TRUFFLEHOG: TrufflehogParser}
#: Each parser's synthetic findings fixture, and a spot inside one of its string values.
FINDINGS = {CYCLONEDX: 'findings.json', GITLEAKS: 'findings.json', TRUFFLEHOG: 'findings.jsonl'}
IN_A_STRING = {CYCLONEDX: b'"Command ', GITLEAKS: b'"AWS Access ', TRUFFLEHOG: b'"trufflehog - '}

#: Where a string value opens: `"key": "` or `"key":"`. The byte goes right after that quote, so it is
#: inside a string whether the match is structural or an escaped quote inside a longer string.
_STRING_VALUE = re.compile(rb'":\s*"')

#: One vulnerability on two components: two findings, `CVE|a@1` and `CVE|b@2`.
TWO_COMPONENT_BOM = json.dumps({
    'bomFormat': 'CycloneDX', 'specVersion': '1.5',
    'components': [{'bom-ref': 'a', 'name': 'a', 'version': '1'}, {'bom-ref': 'b', 'name': 'b', 'version': '2'}],
    'vulnerabilities': [{'id': 'CVE-2024-0001', 'ratings': [{'severity': 'high'}],
                         'affects': [{'ref': 'a'}, {'ref': 'b'}]}],
}).encode()
#: The same report with the bad byte in the key `affects`: it no longer names the components.
TWO_COMPONENT_BOM_BAD_KEY = TWO_COMPONENT_BOM.replace(b'"affects"', b'"aff' + BAD + b'ects"')


def insert_after(raw: bytes, needle: bytes, insert: bytes = BAD) -> bytes:
    """`raw` with `insert` right after the first `needle`."""
    at = raw.index(needle) + len(needle)
    return raw[:at] + insert + raw[at:]


def in_last_string_value(raw: bytes) -> bytes:
    """`raw` with BAD inserted at the start of its last string value."""
    at = list(_STRING_VALUE.finditer(raw))[-1].end()
    return raw[:at] + BAD + raw[at:]


#: Where the text of an XML element opens: just after a `>` that is followed by text, not by a tag.
_XML_TEXT = re.compile(rb'>(?=[^<\s])')


def in_last_xml_text(raw: bytes) -> bytes:
    """`raw` with BAD inserted at the start of its last XML text (PARSE-11)."""
    at = list(_XML_TEXT.finditer(raw))[-1].end()
    return raw[:at] + BAD + raw[at:]


def uids(result):
    return [f.unique_id_from_tool for f in result.findings]


def report(parser, raw, name='report.json'):
    return parser.parse_report(io.BytesIO(raw), name)


class BadByteInAStringTest(unittest.TestCase):
    """One invalid UTF-8 byte inside a string: the findings are read (the byte is U+FFFD), and the report
    may not close anything (K3 (c))."""

    def _clean_and(self, key, insert=BAD):
        raw = fx.read_fixture(key, FINDINGS[key])
        clean = report(PARSERS[key](), raw)
        self.assertTrue(clean.findings)
        return clean, report(PARSERS[key](), insert_after(raw, IN_A_STRING[key], insert))

    def _assert_read_but_closes_nothing(self, key):
        clean, bad = self._clean_and(key)
        self.assertEqual((bad.format_valid, bad.scan_complete, bad.may_close_old, uids(bad)),
                         (True, None, False, uids(clean)))
        self.assertIn(undecodable_diagnostic(1), bad.diagnostics)
        return bad

    def test_cyclonedx_keeps_its_findings_and_closes_nothing(self):
        bad = self._assert_read_but_closes_nothing(CYCLONEDX)
        self.assertEqual(bad.findings[0].description, 'Command ' + REPLACEMENT + 'injection in example-pkg.')

    def test_gitleaks_keeps_its_findings_and_closes_nothing(self):
        self._assert_read_but_closes_nothing(GITLEAKS)

    def test_trufflehog_keeps_its_findings(self):
        self._assert_read_but_closes_nothing(TRUFFLEHOG)

    def test_a_u_fffd_the_tool_wrote_keeps_the_report_complete(self):
        for key in (CYCLONEDX, GITLEAKS):
            for written_as, insert in TOOL_WRITTEN.items():
                with self.subTest(parser=key, written_as=written_as):
                    clean, written = self._clean_and(key, insert)
                    self.assertEqual((written.format_valid, written.scan_complete, written.may_close_old),
                                     (True, True, True))
                    self.assertEqual((uids(written), written.diagnostics), (uids(clean), clean.diagnostics))

    def test_a_bad_byte_in_any_fixture_loses_no_finding_and_closes_nothing(self):
        """Every findings fixture of the three parsers, synthetic and real, with the byte in its last string
        value: the same number of findings, and no authority to close. An XML fixture (CycloneDX, PARSE-11) is
        refused instead: no finding is read and none is closed."""
        for key, parser_class in PARSERS.items():
            for name in fx.fixture_files(key):
                if fx.is_empty_fixture(name):
                    continue
                with self.subTest(parser=key, fixture=name):
                    raw = fx.read_fixture(key, name)
                    clean = report(parser_class(), raw, name)
                    if fixture_format(raw) == 'xml':
                        # PARSE-11: XML is read by expat through `xml_stream`, which does not read around a byte
                        # that is not UTF-8 (the XML of every other scanner is refused the same way): the report is
                        # refused as malformed, which reads no finding and closes none.
                        bad = report(parser_class(), in_last_xml_text(raw), name)
                        self.assertEqual((bad.format_valid, bad.findings, bad.may_close_old), (False, [], False))
                        self.assertIn('not well-formed', ' '.join(bad.diagnostics))
                        continue
                    bad = report(parser_class(), in_last_string_value(raw), name)
                    self.assertEqual((bad.format_valid, len(bad.findings)), (clean.format_valid, len(clean.findings)))
                    self.assertFalse(bad.may_close_old)
                    self.assertIn(undecodable_diagnostic(1), bad.diagnostics)

    def test_a_bad_byte_in_a_key_name_is_read_but_closes_nothing(self):
        """The limit of a tolerant read: `aff\\xffects` is not the key `affects`, so the vulnerability reads as
        one finding with no component. That report must not close the two findings it no longer names."""
        self.assertEqual(uids(report(CycloneDXParser(), TWO_COMPONENT_BOM)),
                         ['CVE-2024-0001|a@1', 'CVE-2024-0001|b@2'])
        bad = report(CycloneDXParser(), TWO_COMPONENT_BOM_BAD_KEY)
        self.assertEqual((bad.format_valid, bad.scan_complete, bad.may_close_old, uids(bad)),
                         (True, None, False, ['CVE-2024-0001']))


class DescribeAndParseAgreeTest(unittest.TestCase):
    """`describe_report` calls a report format-invalid exactly when `parse` refuses it (ParseError).

    `parse_report` never calls `parse` on a format-invalid report, so the refusal is the backstop: a parse
    that cannot read its input may not hand back an empty list for close-old to trust.
    """

    MALFORMED = (b'', b'  \n', b'not json\n', b'{', b'[{"RuleID": ', b'null', b'42', b'"text"', b'[]', b'{}',
                 b'[1, 2]', b'[{"unrelated": true}]', b'{"bomFormat": "SPDX", "vulnerabilities": []}',
                 b'{"bomFormat": "CycloneDX", "vulnerabilities": {}}', b'{"components": null}',
                 b'{"bomFormat": "CycloneDX", "vulnerabilities": [1, "x"]}',
                 b'{"bomFormat": "CycloneDX", "vulnerabilities": [{"id": "CVE-2024-0001"}, null]}',
                 b'\xef\xbb\xbf\xef\xbb\xbf[]', b'\xff\xfe[\x00]\x00', bytes(range(256)))

    def _corpus(self):
        for key in PARSERS:
            for name in fx.fixture_files(key):
                raw = fx.read_fixture(key, name)
                yield f'{key}/{name}', raw
                if _STRING_VALUE.search(raw):
                    yield f'{key}/{name} with a bad byte in a string', in_last_string_value(raw)
                yield f'{key}/{name} with a bad byte for its first character', BAD + raw[1:]
                # PARSE-09 part 2: a UTF-8 byte order mark is ignored by both steps (and two are refused by both).
                yield f'{key}/{name} with a byte order mark', b'\xef\xbb\xbf' + raw
                yield f'{key}/{name} with two byte order marks', b'\xef\xbb\xbf\xef\xbb\xbf' + raw
        yield 'two-component BOM with a bad byte in a key', TWO_COMPONENT_BOM_BAD_KEY
        for index, raw in enumerate(self.MALFORMED):
            yield f'malformed[{index}]', raw

    def test_describe_report_and_parse_agree_on_every_input(self):
        for key, parser_class in PARSERS.items():
            disagree = {}
            for label, raw in self._corpus():
                format_valid = parser_class().describe_report(io.BytesIO(raw), 'report.json')[0]
                try:
                    findings = parser_class().parse(io.BytesIO(raw), 'report.json')
                except ParseError:
                    refused = True
                except Exception as exc:  # noqa: BLE001 - the point is to name what escaped
                    disagree[label] = f'parse raised {type(exc).__name__}: {exc} (the import would answer 500)'
                    continue
                else:
                    refused = False
                    if findings and format_valid is not False:
                        # The findings parse_report hands to the import are the ones parse read.
                        through_report = report(parser_class(), raw).findings
                        if [f.unique_id_from_tool for f in through_report] != [f.unique_id_from_tool for f in findings]:
                            disagree[label] = 'parse_report and parse read different findings'
                if refused != (format_valid is False):
                    disagree[label] = f'describe_report format_valid={format_valid}, parse refused={refused}'
            with self.subTest(parser=key):
                self.assertEqual(disagree, {})

    def test_parse_refusal_names_the_file_and_the_reason(self):
        with self.assertRaises(ParseError) as ctx:
            CycloneDXParser().parse(io.BytesIO(b'{"bomFormat": "CycloneDX", "vulnerabilities": [}'), 'bom.json')
        self.assertIn('bom.json', str(ctx.exception))
        self.assertIn('not valid JSON', str(ctx.exception))
        with self.assertRaises(ParseError) as ctx:
            GitleaksParser().parse(io.BytesIO(b'{"RuleID": "x"}'), 'gitleaks.json')
        self.assertIn('gitleaks.json', str(ctx.exception))
        self.assertIn('JSON array', str(ctx.exception))


class CycloneDxNonObjectVulnerabilityTest(unittest.TestCase):
    """A `vulnerabilities` entry that is not an object used to be skipped, so `[1, "x"]` read as a complete
    scan with no findings and could close the stream. describe_report and parse both refuse it now."""

    def test_a_vulnerability_that_is_not_an_object_is_refused(self):
        valid = {'id': 'CVE-2024-0001', 'ratings': [{'severity': 'high'}]}
        for entries, index in (([1, 'x'], 0), ([None], 0), ([[]], 0), ([valid, 5], 1)):
            raw = json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'components': [],
                              'vulnerabilities': entries}).encode()
            with self.subTest(entries=entries):
                self.assertEqual(CycloneDXParser().describe_report(io.BytesIO(raw), 'bom.json')[:3],
                                 (False, None, [f'vulnerabilities[{index}] is not an object']))
                with self.assertRaises(ParseError):
                    CycloneDXParser().parse(io.BytesIO(raw), 'bom.json')
                result = report(CycloneDXParser(), raw, 'bom.json')
                self.assertEqual((result.format_valid, result.findings, result.may_close_old), (False, [], False))


class OtherLegacyParsersTest(unittest.TestCase):
    """The same pattern (a swallowed read or parse error turned into []) in the other legacy parsers."""

    def test_osv_parse_refuses_a_report_its_reader_cannot_read(self):
        """OSV's parse used the shared reader but answered [] for what it could not read. parse_report never
        reached that (describe_report refuses first); a caller of parse got a convincing empty result."""
        for raw in (b'not json', b'', b'null', b'[]', b'{}', b'{"results": "x"}', b'{"results": null}'):
            with self.subTest(raw=raw):
                self.assertIs(OSVParser().describe_report(io.BytesIO(raw), 'osv.json')[0], False)
                with self.assertRaises(ParseError):
                    OSVParser().parse(io.BytesIO(raw), 'osv.json')

    def test_fortify_reads_a_bare_fvdl_the_way_it_declares_it(self):
        """A bare FVDL declared ISO-8859-1. `describe_report` read its bytes as declared and found a complete
        scan; `parse` re-decoded them as UTF-8 and dropped the byte that is not UTF-8, which turned `-\\xe9-`
        into `--` inside a comment. The XML error was swallowed and 0 findings came back, complete (part 0 made
        that a refusal). Since part 2 `parse` hands the XML parser the same bytes `describe_report` does, so the
        FVDL is read, complete, with its finding."""
        parser = FortifyParser()
        self.assertEqual(parser.describe_report(io.BytesIO(FVDL_LATIN1_COMMENT), 'audit.fvdl')[:2], (True, True))
        result = report(parser, FVDL_LATIN1_COMMENT, 'audit.fvdl')
        self.assertEqual((result.format_valid, result.may_close_old, uids(result)), (True, True, ['PARSE09-0001']))
        self.assertEqual(uids(report(parser, FVDL_LATIN1_CLEAN, 'audit.fvdl')), ['PARSE09-0001'])


def _fvdl(comment: bytes) -> bytes:
    return (b'<?xml version="1.0" encoding="ISO-8859-1"?>\n'
            b'<FVDL xmlns="xmlns://www.fortifysoftware.com/schema/fvdl">'
            b'<Build><SourceFiles/></Build>' + comment +
            b'<Vulnerabilities><Vulnerability><ClassInfo><ClassID>C1</ClassID><Kingdom>Input Validation</Kingdom>'
            b'<Type>SQL Injection</Type><DefaultSeverity>4.0</DefaultSeverity></ClassInfo>'
            b'<InstanceInfo><InstanceID>PARSE09-0001</InstanceID><InstanceSeverity>4.0</InstanceSeverity>'
            b'<Confidence>5.0</Confidence></InstanceInfo><AnalysisInfo><Unified><Trace><Primary><Entry>'
            b'<Node isDefault="true"><SourceLocation path="src/Repo.java" line="10"/></Node>'
            b'</Entry></Primary></Trace></Unified></AnalysisInfo></Vulnerability></Vulnerabilities></FVDL>')


FVDL_LATIN1_COMMENT = _fvdl(b'<!-- reviewed -\xe9- by the team -->')
FVDL_LATIN1_CLEAN = _fvdl(b'')
#: The same FVDL declared UTF-8 (part 2): clean, with a byte that is not UTF-8 in a file path (`src/Caf<E9>.java`), and
#: with a valid UTF-8 e-acute there. The ISO-8859-1 one holds the Latin-1 e-acute, the single byte E9.
FVDL_UTF8_CLEAN = FVDL_LATIN1_CLEAN.replace(b'ISO-8859-1', b'UTF-8')
FVDL_UTF8_STRAY_BYTE = FVDL_UTF8_CLEAN.replace(b'src/Repo.java', b'src/Caf\xe9.java')
FVDL_UTF8_CAFE = FVDL_UTF8_CLEAN.replace(b'src/Repo.java', 'src/Caf\u00e9.java'.encode('utf-8'))
FVDL_LATIN1_CAFE = FVDL_LATIN1_CLEAN.replace(b'src/Repo.java', b'src/Caf\xe9.java')


class _ImportTestCase(unittest.TestCase):
    """An app on a fresh schema, and the import helpers the end-to-end tests share."""

    def setUp(self):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _svc(self):
        from services.import_service import ImportService
        return ImportService(self.db.session)

    def _import(self, raw, scan_type, filename, reimport=False):
        """The first run (build 1), or a reimport with close_old_findings as the newer run (build 2): without
        the build ids the run's order is unknown and close-old is skipped whatever the report says."""
        if reimport:
            call, kwargs = self._svc().reimport_scan, {'close_old_findings': True, 'build_id': '2'}
        else:
            call, kwargs = self._svc().import_scan, {'build_id': '1'}
        return call(product_name='MyApp', project_name='backend', environment_name='dev', scan_type=scan_type,
                    file_obj=io.BytesIO(raw), filename=filename, **kwargs)

    def _active_uids(self):
        from models import NativeFinding
        return sorted(f.unique_id_from_tool for f in
                      self.db.session.query(NativeFinding).filter_by(active=True).all())

    def _assert_incomplete(self, result, parsed, new, diagnostic=undecodable_diagnostic(1)):
        self.assertEqual((result.status, result.findings_parsed, result.findings_closed, result.findings_new),
                         ('unknown', parsed, 0, new))
        self.assertTrue((result.close_skip_reason or '').startswith('report_incomplete'), result.close_skip_reason)
        self.assertIn(diagnostic, result.diagnostics)


class ImportClosesNothingOnABadByteTest(_ImportTestCase):
    """The failure in the plan, end to end: a reimport with close_old_findings of a report that
    `parse` could not read used to close every open finding in the stream."""

    def _assert_reimport_closes_nothing(self, key):
        raw = fx.read_fixture(key, FINDINGS[key])
        self._import(raw, key, FINDINGS[key])
        before = self._active_uids()
        self.assertEqual(len(before), 2)

        result = self._import(insert_after(raw, IN_A_STRING[key]), key, FINDINGS[key], reimport=True)

        self._assert_incomplete(result, parsed=2, new=0)
        self.assertEqual(self._active_uids(), before)

    def test_cyclonedx_bad_byte_reimport_closes_nothing(self):
        self._assert_reimport_closes_nothing(CYCLONEDX)

    def test_gitleaks_bad_byte_reimport_closes_nothing(self):
        self._assert_reimport_closes_nothing(GITLEAKS)

    def test_a_bad_byte_in_a_key_name_imports_and_closes_nothing(self):
        """The report now names one finding with no component instead of two. It is imported, and the two
        findings it no longer names stay open."""
        self._import(TWO_COMPONENT_BOM, CYCLONEDX, 'bom.json')
        before = self._active_uids()
        self.assertEqual(before, ['CVE-2024-0001|a@1', 'CVE-2024-0001|b@2'])

        result = self._import(TWO_COMPONENT_BOM_BAD_KEY, CYCLONEDX, 'bom.json', reimport=True)

        self._assert_incomplete(result, parsed=1, new=1)
        self.assertEqual(self._active_uids(), sorted(before + ['CVE-2024-0001']))

    def test_a_bad_byte_outside_a_string_is_refused_as_a_whole(self):
        """The byte takes the place of a structural character: not JSON with the byte read as U+FFFD
        either, so the report is format-invalid. Recorded, nothing written, nothing closed."""
        from models import NativeFinding
        raw = fx.read_fixture(CYCLONEDX, 'findings.json')
        self._import(raw, CYCLONEDX, 'findings.json')
        before = self._active_uids()

        at = raw.index(b'"vulnerabilities"')
        result = self._import(raw[:at] + BAD + raw[at + 1:], CYCLONEDX, 'findings.json', reimport=True)

        self.assertEqual((result.status, result.findings_closed, result.findings_new),
                         ('format_invalid', 0, 0))
        self.assertIn('not valid JSON', result.diagnostics)
        self.assertEqual(self._active_uids(), before)
        self.assertEqual(self.db.session.query(NativeFinding).count(), len(before))

    def test_an_fvdl_that_is_not_what_it_declares_is_refused_and_closes_nothing(self):
        """Fortify: a bare FVDL that declares UTF-8 and holds a byte that is not. Both steps refuse it (before
        part 2 only `describe_report` did, and `parse` read it with the byte dropped): recorded as
        format-invalid, nothing is written and nothing is closed."""
        self._import(FVDL_UTF8_CLEAN, 'Fortify Scan', 'audit.fvdl')
        before = self._active_uids()
        self.assertEqual(before, ['PARSE09-0001'])

        result = self._import(FVDL_UTF8_STRAY_BYTE, 'Fortify Scan', 'audit.fvdl', reimport=True)

        self.assertEqual((result.status, result.findings_closed, result.findings_new), ('format_invalid', 0, 0))
        self.assertIn('not well-formed XML', result.diagnostics)
        self.assertEqual(self._active_uids(), before)



# ===========================================================================
# Part 1, organizer decision 1: a value of the wrong type is read as absent, never a 500
# ===========================================================================

UNREAD = 'unread'          # read; the value noted: not complete, "could not be read" names its place
INCOMPLETE = 'incomplete'  # read; not complete, for a reason describe_report states
REFUSED = 'refused'        # format_valid False, or ParseError
READ = 'read'              # read as before, complete as the clean fixture

#: One case for each class the fuzzer found before part 1 (dd7ef6b, seed 20260930): (parser key, fixture,
#: path, value, what it reads as now). On the code before part 1, 40 of these raised, which the import answers
#: with 500, and 9 read as complete although a finding was lost or a value of the wrong type became part of one.
WRONG_TYPE_CASES = [
    ('Trivy Scan', 'findings.json', ('Results', 1, 'Target'), 5, UNREAD),
    ('Trivy Scan', 'findings.json', ('Results', 0, 'Vulnerabilities'), 5, UNREAD),
    ('Trivy Scan', 'findings.json', ('Results', 0, 'Vulnerabilities'), '', UNREAD),
    ('Trivy Scan', 'findings.json', ('Results', 0, 'Vulnerabilities', 1), 'text', UNREAD),
    ('Trivy Scan', 'findings.json', ('Results', 0, 'Vulnerabilities', 1, 'VulnerabilityID'), 5, UNREAD),
    ('Trivy Scan', 'findings.json', ('Results', 0, 'Vulnerabilities', 1, 'Description'), 5, UNREAD),
    ('Trivy Scan', 'findings.json', ('Results', 0, 'Vulnerabilities', 0, 'CVSS'), 5, UNREAD),
    ('Trivy Scan', 'findings.json', ('Results', 0, 'Vulnerabilities', 0, 'CVSS', 'nvd'), 5, UNREAD),
    ('Trivy Scan', 'findings.json', ('Results', 0, 'Vulnerabilities', 0, 'CVSS', 'nvd', 'V3Score'), 'text', UNREAD),
    ('Trivy Scan', 'findings.json', ('Results', 0, 'Vulnerabilities', 0, 'CVSS', 'nvd', 'V3Vector'), 5, UNREAD),
    ('Trivy Scan', 'findings.json', ('Results', 0, 'Vulnerabilities', 0, 'CweIDs'), 5, UNREAD),
    ('Trivy Scan', 'real-defectdojo-all-statuses.json', ('Results', 0, 'Vulnerabilities', 0, 'References'), 5,
     UNREAD),
    ('Trivy Scan', 'real-defectdojo-misconfigurations-and-secrets.json', ('Results', 1, 'Misconfigurations', 0), 5,
     UNREAD),
    ('Trivy Scan', 'findings.json', ('Results', 3, 'Secrets', 0, 'StartLine'), 'text', UNREAD),
    ('Trivy Scan', 'empty-real-defectdojo-scheme-2-no-vuln.json', ('Results',), [1, 'x'], UNREAD),
    ('Snyk Scan', 'findings.json', ('vulnerabilities', 0), 5, UNREAD),
    ('Snyk Scan', 'findings.json', ('vulnerabilities', 0, 'identifiers', 'CVE'), {'k': 'v'}, UNREAD),
    ('Snyk Scan', 'findings.json', ('vulnerabilities', 0, 'references', 0), 'text', UNREAD),
    ('Snyk Scan', 'findings.json', ('vulnerabilities', 0, 'cvssScore'), 'text', UNREAD),
    ('Snyk Scan', 'findings.json', ('vulnerabilities',), None, INCOMPLETE),
    ('Snyk Scan', 'real-defectdojo-all-projects-many-vulns.json', (0, 'vulnerabilities'), '', REFUSED),
    ('SARIF', 'empty.sarif', ('runs', 0, 'tool', 'driver', 'name'), 5, UNREAD),
    ('SARIF', 'empty.sarif', ('runs', 0, 'tool', 'driver', 'rules'), 'text', UNREAD),
    ('SARIF', 'empty.sarif', ('runs', 0, 'invocations'), 5, INCOMPLETE),
    ('SARIF', 'findings.sarif', ('runs', 0, 'results', 1, 'ruleId'), 5, UNREAD),
    ('SARIF', 'findings.sarif', ('runs', 0, 'results', 0, 'locations'), {'k': 'v'}, UNREAD),
    ('SARIF', 'findings.sarif', ('runs', 0, 'results', 0, 'message', 'text'), 5, UNREAD),
    ('Semgrep', 'findings.sarif', ('runs', 0, 'tool', 'driver', 'rules', 1, 'shortDescription'), 5, UNREAD),
    ('Dependency Check Scan', 'embedded-archives.json', ('dependencies', 0), {'k': 'v'}, UNREAD),
    ('Dependency Check Scan', 'embedded-archives.json', ('dependencies', 0, 'vulnerabilities'), 5, UNREAD),
    ('Dependency Check Scan', 'embedded-archives.json', ('dependencies', 0, 'vulnerabilities'), None, UNREAD),
    ('Dependency Check Scan', 'embedded-archives.json', ('dependencies', 0, 'vulnerabilities', 0, 'source'), 5,
     UNREAD),
    ('Dependency Check Scan', 'embedded-archives.json', ('dependencies', 0, 'vulnerabilities', 0, 'description'),
     5, UNREAD),
    ('Dependency Check Scan', 'findings.json', ('dependencies', 0, 'packages'), {'k': 'v'}, UNREAD),
    ('Dependency Check Scan', 'findings.json', ('dependencies', 0, 'packages', 0, 'id'), 5, UNREAD),
    ('Dependency Check Scan', 'findings.json', ('dependencies', 0, 'vulnerabilities', 0, 'cwes'), 5, UNREAD),
    ('Dependency Check Scan', 'findings.json', ('dependencies', 0, 'vulnerabilities', 0, 'cvssv3', 'baseScore'),
     'text', UNREAD),
    ('Dependency Check Scan', 'findings.json', ('dependencies', 0, 'vulnerabilities', 0, 'cvssv3', 'baseSeverity'),
     5, UNREAD),
    ('CycloneDX SBOM', 'findings.json', ('components', 0, 'name'), {'k': 'v'}, UNREAD),
    ('CycloneDX SBOM', 'findings.json', ('components', 1, 'purl'), 5, UNREAD),
    ('CycloneDX SBOM', 'findings.json', ('vulnerabilities', 0, 'affects'), 5, UNREAD),
    ('CycloneDX SBOM', 'findings.json', ('vulnerabilities', 0, 'affects', 0, 'ref'), {'k': 'v'}, UNREAD),
    ('Gitleaks Scan', 'findings.json', (0,), 5, REFUSED),
    ('OSV Scan', 'findings.json', ('results', 0, 'source'), 5, UNREAD),
    ('OSV Scan', 'findings.json', ('results', 0, 'source', 'path'), 5, UNREAD),
    ('OSV Scan', 'findings.json', ('results', 0, 'packages', 0, 'package', 'purl'), 5, UNREAD),
    ('OSV Scan', 'findings.json', ('results', 0, 'packages', 0, 'vulnerabilities'), None, INCOMPLETE),
    ('OSV Scan', 'findings.json', ('results', 0, 'packages', 0, 'vulnerabilities', 0, 'severity'), 5, UNREAD),
    # A reference that is neither an object nor text is skipped, as it always was: references are not the
    # finding's identity. It raised in the CVE record; now it is only left out.
    ('OSV Scan', 'findings.json', ('results', 0, 'packages', 0, 'vulnerabilities', 0, 'references'), [1, 'x'], READ),
]

def with_value(key, fixture, path, value):
    """The fixture with `value` at `path`, serialised the way the fuzzer serialises it."""
    raw = fx.read_fixture(key, fixture)
    return _Doc(raw, fixture_format(raw)).with_value(path, value)


def parse(key, raw, name='report.json'):
    return _predefined_parsers()[key].parse_report(io.BytesIO(raw), name)


class WrongTypesAreReadAsAbsentTest(unittest.TestCase):

    def test_every_class_the_fuzzer_found_is_read_or_refused_never_raised(self):
        for key, fixture, path, value, outcome in WRONG_TYPE_CASES:
            with self.subTest(key=key, fixture=fixture, path=path_text(path), value=value):
                clean = parse(key, fx.read_fixture(key, fixture), fixture)
                try:
                    result = parse(key, with_value(key, fixture, path, value), fixture)
                except ParseError:
                    self.assertEqual(outcome, REFUSED)
                    continue
                if outcome == REFUSED:
                    self.assertIs(result.format_valid, False, result.diagnostics)
                    continue
                self.assertIs(result.format_valid, True, result.diagnostics)
                unread = [d for d in result.diagnostics if 'could not be read' in d]
                if outcome == READ:
                    self.assertEqual((result.may_close_old, len(result.findings), unread),
                                     (clean.may_close_old, len(clean.findings), []))
                    continue
                self.assertIsNone(result.scan_complete, result.diagnostics)
                self.assertFalse(result.may_close_old)
                if outcome == UNREAD:
                    self.assertEqual(len(unread), 1, result.diagnostics)
                    self.assertIn(path_text(path), unread[0])
                    self.assertTrue(unread[0].endswith('findings are imported but nothing is closed'), unread[0])

    def test_a_finding_with_one_unreadable_value_keeps_its_identity(self):
        path = ('Results', 0, 'Vulnerabilities', 0, 'CVSS', 'nvd', 'V3Score')
        clean = parse('Trivy Scan', fx.read_fixture('Trivy Scan', 'findings.json'))
        result = parse('Trivy Scan', with_value('Trivy Scan', 'findings.json', path, 'text'))
        self.assertEqual(uids(result), uids(clean))
        self.assertIsNotNone(clean.findings[0].cvssv3_score)
        self.assertIsNone(result.findings[0].cvssv3_score)
        self.assertEqual([f.cvssv3_score for f in result.findings[1:]], [f.cvssv3_score for f in clean.findings[1:]])

    def test_every_value_is_the_type_its_field_holds(self):
        """No legacy parser hands the import a number or an object where a finding holds text (the database or
        the dedup would raise on it later)."""
        text_fields = ('title', 'description', 'mitigation', 'refs', 'component_name', 'component_version',
                       'file_path', 'cve', 'unique_id_from_tool')
        for key, fixture, path, value, _outcome in WRONG_TYPE_CASES:
            try:
                result = parse(key, with_value(key, fixture, path, value), fixture)
            except ParseError:
                continue
            for finding in result.findings:
                with self.subTest(key=key, path=path_text(path), value=value, finding=finding.unique_id_from_tool):
                    for name in text_fields:
                        self.assertIsInstance(getattr(finding, name), (str, type(None)), name)
                    self.assertIsInstance(finding.line, (int, type(None)))
                    self.assertIsInstance(finding.cvssv3_score, (int, float, type(None)))

    def test_no_legacy_fixture_has_an_unreadable_value(self):
        for key in LEGACY_KEYS:
            for name in fx.fixture_files(key):
                with self.subTest(key=key, fixture=name):
                    result = fx.parse_fixture(key, name)
                    self.assertEqual([d for d in result.diagnostics if 'could not be read' in d], [])

    def test_a_direct_parse_reads_the_same_findings(self):
        """Outside parse_report nothing collects the notes; the findings are the same."""
        from services.parsers.trivy import TrivyParser
        raw = with_value('Trivy Scan', 'findings.json', ('Results', 0, 'Vulnerabilities', 0, 'CVSS'), 5)
        self.assertEqual([f.unique_id_from_tool for f in TrivyParser().parse(io.BytesIO(raw), 'r.json')],
                         uids(parse('Trivy Scan', raw)))

    def test_trivys_null_finding_array_is_its_clean_form(self):
        """Trivy wrote `"Vulnerabilities": null` for a clean target before its arrays were omitempty: complete,
        the target's findings gone. The fuzzer's DOCUMENTED_CLEAN_FORMS lists exactly this."""
        result = parse('Trivy Scan', with_value('Trivy Scan', 'findings.json', ('Results', 0, 'Vulnerabilities'), None))
        self.assertEqual((result.may_close_old, len(result.findings)), (True, 3))


class ReadProblemsDiagnosticTest(unittest.TestCase):

    def test_three_places_are_named_and_the_rest_counted(self):
        problems = ReadProblems()
        for index in range(5):
            problems.note(f'items[{index}].name', 'is a number, expected text')
        self.assertEqual(problems.diagnostic(),
                         '5 values could not be read (items[0].name is a number, expected text; items[1].name is a '
                         'number, expected text; items[2].name is a number, expected text; 2 more); findings are '
                         'imported but nothing is closed')

    def test_a_place_from_the_report_is_printable_and_bounded(self):
        problems = ReadProblems()
        problems.note('CVSS.' + 'x' * 200 + '\n\x1b[31m', 'is a number, expected an object')
        text = problems.diagnostic()
        self.assertTrue(text.startswith('1 value could not be read (CVSS.xxx'))
        self.assertNotIn('\n', text)
        self.assertNotIn('\x1b', text)
        self.assertLess(len(text), 200)


class UndecodableBytesInTheOtherLegacyParsersTest(unittest.TestCase):
    """K3 (c) for the parsers part 0 left: a byte that is not UTF-8 inside a string keeps the findings (`parse`
    drops it, as before) and the report closes nothing."""

    FIXTURES = (('Trivy Scan', 'findings.json'), ('Snyk Scan', 'findings.json'), ('SARIF', 'findings.sarif'),
                ('Semgrep', 'findings.sarif'), ('OSV Scan', 'findings.json'),
                ('Dependency Check Scan', 'findings.json'), ('Dependency Check Scan', 'findings-xml.xml'))

    def test_a_bad_byte_in_a_string_keeps_the_findings_and_closes_nothing(self):
        for key, name in self.FIXTURES:
            with self.subTest(key=key, fixture=name):
                raw = fx.read_fixture(key, name)
                clean = parse(key, raw, name)
                self.assertTrue(clean.may_close_old)
                if raw.lstrip().startswith(b'<'):
                    at = raw.index(b'<description>') + len(b'<description>')
                    bad = raw[:at] + BAD + raw[at:]
                else:
                    bad = in_last_string_value(raw)
                result = parse(key, bad, name)
                self.assertEqual((result.format_valid, result.scan_complete, len(result.findings)),
                                 (True, None, len(clean.findings)))
                self.assertIn(undecodable_diagnostic(1), result.diagnostics)

    def test_a_u_fffd_the_tool_wrote_keeps_the_report_complete(self):
        raw = fx.read_fixture('Trivy Scan', 'findings.json')
        at = list(_STRING_VALUE.finditer(raw))[-1].end()
        written = raw[:at] + REPLACEMENT.encode('utf-8') + raw[at:]
        self.assertIs(parse('Trivy Scan', written).may_close_old, True)


# ===========================================================================
# Part 1, organizer decision 2: the slow patterns are linear, with the regex's results
# ===========================================================================

#: 100 KB of the input each rewritten function used to be quadratic (or exponential) on must take less than this.
TIME_LIMIT = 0.5 * float(os.environ.get('TEST_TIME_FACTOR') or 1)
HUNDRED_KB = 100 * 1024


def timed(function, *args):
    start = time.perf_counter()
    result = function(*args)
    return result, time.perf_counter() - start


def generated(rng, tokens, count=14):
    return ''.join(rng.choice(tokens) for _ in range(rng.randint(0, count)))


# The SARIF help-text processing as it was, for comparison (sarif.py before part 1).
_OLD_DIAMOND = r'#*\s*\N{GEM STONE}.*?(?:\n|$)'
_OLD_PRO_LINK = r'.*?sg\.run/pro.*?(?:\n|$)'
_OLD_REFERENCES = r'<(?:b|strong)>References:?</(?:b|strong)>|#+\s*References:?|(?:\n\s*References:)'
_OLD_MARKDOWN_LINK = r'\[.*?\]\((https?://[^\s\)]+)\)'


def _old_help_guidance(raw_help):
    mitigation, extracted_refs = "", []
    if raw_help:
        cleaned_help = re.sub(_OLD_DIAMOND, '', raw_help, flags=re.IGNORECASE)
        cleaned_help = re.sub(_OLD_PRO_LINK, '', cleaned_help, flags=re.IGNORECASE)
        ref_split = re.split(_OLD_REFERENCES, cleaned_help, flags=re.IGNORECASE)
        mitigation = ref_split[0].strip()
        if len(ref_split) > 1:
            for r_line in ref_split[1].splitlines():
                m_url = re.search(_OLD_MARKDOWN_LINK, r_line)
                if m_url:
                    u = m_url.group(1).strip()
                    if u not in extracted_refs:
                        extracted_refs.append(u)
                else:
                    m_plain = re.search(r'(https?://[^\s\)]+)', r_line)
                    if m_plain:
                        u = m_plain.group(1).strip()
                        if u not in extracted_refs:
                            extracted_refs.append(u)
    return mitigation, extracted_refs


SARIF_TOKENS = ('#', '##', ' ', '  ', '\n', '\n\n', '\t', '\r', ' ', ' ', '\N{GEM STONE}', 'x',
                ' Pro rules at sg.run/pro', 'SG.RUN/PRO', 'ſg.run/pro', 'sg.run/prox', 'References',
                'references:', 'REFERENCES:', 'References:', '<b>', '</b>', '<strong>', '</strong>',
                '<b>References</strong>', '[', ']', '(', ')', '](', '[x](http://a.b/c)', 'http://x', 'https://y/z',
                'Fix it.', '- ', '*')


class SarifHelpTextTest(unittest.TestCase):

    def test_each_step_gives_the_regexs_result(self):
        rng = random.Random(20260930)
        for _ in range(4000):
            text = generated(rng, SARIF_TOKENS)
            with self.subTest(text=text):
                self.assertEqual(sarif._strip_diamond_promos(text),
                                 re.sub(_OLD_DIAMOND, '', text, flags=re.IGNORECASE))
                self.assertEqual(sarif._drop_pro_link_lines(text), re.sub(_OLD_PRO_LINK, '', text, flags=re.IGNORECASE))
                parts = re.split(_OLD_REFERENCES, text, flags=re.IGNORECASE)
                self.assertEqual(sarif._split_references(text), (parts[0], parts[1] if len(parts) > 1 else None))
                for line in text.splitlines():
                    found = re.search(_OLD_MARKDOWN_LINK, line)
                    self.assertEqual(sarif._markdown_link_url(line), found.group(1) if found else None)
                self.assertEqual(sarif.help_guidance(text), _old_help_guidance(text))

    def test_the_title_drops_parentheses_as_the_regex_did(self):
        rng = random.Random(7)
        for _ in range(4000):
            text = generated(rng, ('(', ')', 'a', ' ', '\n', "('x')", '()'))
            with self.subTest(text=text):
                self.assertEqual(sarif._without_parentheses(text), re.sub(r"\(.*?\)", "", text))

    def test_long_help_lines_take_linear_time(self):
        cases = {
            'hashes before a diamond': ('#' * HUNDRED_KB + 'x', sarif._strip_diamond_promos),
            'whitespace before a diamond': (' ' * HUNDRED_KB + 'x', sarif._strip_diamond_promos),
            'a line without sg.run/pro': ('a' * HUNDRED_KB, sarif._drop_pro_link_lines),
            'hashes without References': ('#' * HUNDRED_KB, lambda t: sarif._split_references(t)),
            'line breaks without References': ('\n' * HUNDRED_KB, lambda t: sarif._split_references(t)),
            'brackets without a link': ('[' * HUNDRED_KB, sarif._markdown_link_url),
            'links without a closing parenthesis': ('[](http://' * (HUNDRED_KB // 10), sarif._markdown_link_url),
            'parentheses without a closing one': ('(' * HUNDRED_KB, sarif._without_parentheses),
        }
        for label, (text, function) in cases.items():
            with self.subTest(label):
                _result, seconds = timed(function, text)
                self.assertLess(seconds, TIME_LIMIT)

    def test_help_text_past_the_limit_is_not_read(self):
        """K4: MAX_HELP_CHARS bounds what is read, so a References section after it is not found."""
        head = 'Use parameterised queries.\n'
        tail = '## References\n- https://example.test/a\n'
        within = sarif.help_guidance(head + tail)
        self.assertEqual(within, ('Use parameterised queries.', ['https://example.test/a']))
        padded = head + 'x' * sarif.MAX_HELP_CHARS + '\n' + tail
        self.assertEqual(sarif.help_guidance(padded)[1], [])

    def test_a_report_with_long_help_on_every_rule_parses_quickly(self):
        rules = [{'id': f'rule-{i}', 'help': {'markdown': '#' * HUNDRED_KB}} for i in range(3)]
        results = [{'ruleId': f'rule-{i % 3}', 'message': {'text': 'm'},
                    'locations': [{'physicalLocation': {'artifactLocation': {'uri': f'src/f{i}.py'},
                                                        'region': {'startLine': 1}}}]} for i in range(50)]
        raw = json.dumps({'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'x', 'rules': rules}},
                                                         'results': results}]}).encode()
        result, seconds = timed(parse, 'SARIF', raw)
        self.assertEqual(len(result.findings), 50)
        self.assertLess(seconds, 2 * TIME_LIMIT)


# The Fortify template rendering as it was, for comparison (fortify.py before part 1).
_OLD_REPLACE_RE = re.compile(r'<Replace\s+key="([^"]*)"[^>]*?/>')
_OLD_PARAGRAPH_RE = re.compile(r'<Paragraph>(.*?)</Paragraph>', re.S)
_OLD_ALT_PARAGRAPH_RE = re.compile(r'<AltParagraph>(.*?)</AltParagraph>', re.S)
_OLD_TAG_STRIP_RE = re.compile(r'<[^>]+>')


def _old_clean_rich_text(raw):
    if not raw:
        return ""
    text = _OLD_TAG_STRIP_RE.sub(" ", raw)
    text = html.unescape(text)
    text = fortify._WHITESPACE_RE.sub(' ', text)
    text = "\n".join(line.strip() for line in text.splitlines())
    return re.sub(r'\n{3,}', '\n\n', text).strip()


def _old_render_template(raw, values):
    if not raw:
        return ""
    text = raw
    while True:
        rendered = fortify._IFDEF_RE.sub(
            lambda m: m.group(3) if ((m.group(2) in values) == (m.group(1) == 'IfDef')) else '', text)
        if rendered == text:
            break
        text = rendered
    slots = []

    def park(key):
        slots.append(values[key])
        return f'\x00{len(slots) - 1}\x00'

    def fill(fragment):
        if any(key not in values for key in _OLD_REPLACE_RE.findall(fragment)):
            return None
        return _OLD_REPLACE_RE.sub(lambda m: park(m.group(1)), fragment)

    def paragraph(m):
        body = m.group(1)
        filled = fill(_OLD_ALT_PARAGRAPH_RE.sub('', body))
        if filled is not None:
            return filled
        for alt in _OLD_ALT_PARAGRAPH_RE.findall(body):
            filled = fill(alt)
            if filled is not None:
                return filled
        return ''

    text = _OLD_PARAGRAPH_RE.sub(paragraph, text)
    text = _OLD_ALT_PARAGRAPH_RE.sub('', text)
    text = _OLD_REPLACE_RE.sub(lambda m: park(m.group(1)) if m.group(1) in values else '', text)
    return fortify._SLOT_RE.sub(lambda m: slots[int(m.group(1))], _old_clean_rich_text(text))


FORTIFY_TOKENS = ('<Paragraph>', '</Paragraph>', '<AltParagraph>', '</AltParagraph>', '<Replace key="a"/>',
                  '<Replace key="b" link="x"/>', '<Replace key="zz"/>', '<Replace  key="a">', '<Replace key="a"',
                  '<Replace\nkey="b"/>', '<Replace key="a"/', '<IfDef var="a">', '<IfNotDef var="b">',
                  '<IfDef var="zz">', '</IfDef>', '</IfNotDef>', '<IfDef>', '<Content>', '</Content>', '<code>',
                  '</code>', 'word', ' ', '\n', '\t', '<', '>', '/', '/>', '"', '&amp;', '&lt;x&gt;', '<>',
                  'List<String>')
FORTIFY_VALUES = {'a': 'A<b>', 'b': 'B & C'}


class FortifyTemplateTest(unittest.TestCase):

    def test_rendering_gives_what_the_regexes_gave(self):
        rng = random.Random(20260930)
        parser = FortifyParser()
        for _ in range(6000):
            template = generated(rng, FORTIFY_TOKENS, count=24)
            with self.subTest(template=template):
                self.assertEqual(parser._render_template(template, FORTIFY_VALUES),
                                 _old_render_template(template, FORTIFY_VALUES))

    def test_each_scanner_gives_its_regexs_matches(self):
        rng = random.Random(11)
        for _ in range(4000):
            text = generated(rng, FORTIFY_TOKENS, count=24)
            with self.subTest(text=text):
                self.assertEqual([(s, e, b) for s, e, b in fortify._tag_spans(text, '<Paragraph>', '</Paragraph>')],
                                 [(m.start(), m.end(), m.group(1)) for m in _OLD_PARAGRAPH_RE.finditer(text)])
                self.assertEqual(list(fortify._replace_tags(text)),
                                 [(m.start(), m.end(), m.group(1)) for m in _OLD_REPLACE_RE.finditer(text)])
                self.assertEqual(fortify._strip_tags(text), _OLD_TAG_STRIP_RE.sub(' ', text))

    def test_unclosed_template_tags_take_linear_time(self):
        """The plan's probe: 8,000 unclosed <Paragraph> took 2.2 s, once per finding."""
        parser = FortifyParser()
        for unit in ('<Paragraph>', '<AltParagraph>', '<Replace key="x"', '<IfDef var="x">', '<'):
            template = (unit * (HUNDRED_KB // len(unit) + 1))[:HUNDRED_KB]
            with self.subTest(unit=unit):
                _result, seconds = timed(parser._render_template, template, {'x': '1'})
                self.assertLess(seconds, TIME_LIMIT)

    def test_deep_ifdef_nesting_stops_after_the_pass_limit(self):
        parser = FortifyParser()
        depth = fortify._IFDEF_MAX_PASSES
        within = '<IfDef var="x">' * depth + 'kept' + '</IfDef>' * depth
        self.assertEqual(parser._render_template(within, {'x': '1'}), _old_render_template(within, {'x': '1'}))
        deep = '<IfDef var="x">' * 4000 + 'kept' + '</IfDef>' * 4000
        rendered, seconds = timed(parser._render_template, deep, {'x': '1'})
        self.assertLess(seconds, TIME_LIMIT)
        self.assertEqual(rendered, 'kept')

    def test_a_report_with_a_hostile_template_parses_quickly(self):
        body = '&lt;Paragraph&gt;' * (HUNDRED_KB // len('<Paragraph>'))
        raw = FVDL_LATIN1_CLEAN.replace(b'<Build>', b'<Description classID="C1"><Abstract>' + body.encode()
                                        + b'</Abstract></Description><Build>')
        result, seconds = timed(parse, 'Fortify Scan', raw, 'audit.fvdl')
        self.assertEqual(len(result.findings), 1)
        self.assertLess(seconds, 2 * TIME_LIMIT)


class DependencyCheckFixStatementTest(unittest.TestCase):
    """`_FIX_STATEMENT_PATTERNS[4]` read `1and2` both as one version and as two: exponential on a failed match."""

    OLD = re.compile(
        r'\bversions?\s+v?\d[\w.+-]*(?:\s*(?:,\s*and|,|and|&)\s*v?\d[\w.+-]*)*\s+'
        r'(?:patch|fix|resolve|address|correct)(?:es|ed)?\b.+?(?=\.\s|\.+$|$)', re.IGNORECASE)
    TOKENS = ('version', 'versions', 'Versions', ' ', '  ', '\n', '1', '2.3', 'v4', '4.1.135.Final', 'and', 'AND',
              ',', ', ', '&', ' and ', 'fix', 'fixes', 'patched', 'resolve', 'address', 'corrected', 'x', 'the',
              'issue', '.', '. ', '..', 'a', '-', '+', 'andv2', '1and2', 'v')

    def test_the_pattern_matches_what_it_matched(self):
        rng = random.Random(20260930)
        pattern = owasp_dep_check._FIX_STATEMENT_PATTERNS[4]
        for _ in range(20000):
            text = generated(rng, self.TOKENS)
            old, new = self.OLD.search(text), pattern.search(text)
            with self.subTest(text=text):
                self.assertEqual((new.span(), new.group(0)) if new else None,
                                 (old.span(), old.group(0)) if old else None)

    def test_the_netty_statement_is_still_read(self):
        self.assertEqual(owasp_dep_check.extract_mitigation_from_description(
            'Netty has a bug. Versions 4.1.135.Final and 4.2.15.Final patch the issue. Upgrade.'),
            'Versions 4.1.135.Final and 4.2.15.Final patch the issue')

    def test_versions_joined_by_and_take_linear_time(self):
        text = 'versions ' + 'and'.join(str(n) for n in range(1, 41)) + ' x'
        _result, seconds = timed(owasp_dep_check.extract_mitigation_from_description, text)
        self.assertLess(seconds, TIME_LIMIT)


# ===========================================================================
# Part 1, organizer decision 3: an FPR is read within size limits (K5)
# ===========================================================================

#: An FVDL with two findings in one source file, and the FPR members that hold that file.
TWO_FINDINGS_FVDL = _fvdl(b'').replace(
    b'</Vulnerability></Vulnerabilities>',
    b'</Vulnerability><Vulnerability><ClassInfo><ClassID>C1</ClassID><Type>SQL Injection</Type>'
    b'<DefaultSeverity>4.0</DefaultSeverity></ClassInfo><InstanceInfo><InstanceID>PARSE09-0002</InstanceID>'
    b'<InstanceSeverity>4.0</InstanceSeverity></InstanceInfo><AnalysisInfo><Unified><Trace><Primary><Entry>'
    b'<Node isDefault="true"><SourceLocation path="src/Repo.java" line="12"/></Node>'
    b'</Entry></Primary></Trace></Unified></AnalysisInfo></Vulnerability></Vulnerabilities>')
INDEX_XML = b'<index><entry key="src/Repo.java">src-archive/0</entry></index>'
SOURCE = b''.join(b'line %d\n' % n for n in range(1, 40))


def fpr(members):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as zf:
        for name, data in members:
            zf.writestr(name, data)
    return out.getvalue()


def source_fpr(source=SOURCE):
    return fpr([('audit.fvdl', TWO_FINDINGS_FVDL), ('src-archive/index.xml', INDEX_XML), ('src-archive/0', source)])


class FprLimitsTest(unittest.TestCase):

    def test_the_source_bundle_still_gives_snippets_and_line_identities(self):
        findings = parse('Fortify Scan', source_fpr(), 'scan.fpr').findings
        self.assertEqual([f.line for f in findings], [10, 12])
        self.assertIn('line 10', findings[0].description)
        self.assertTrue(all(f.sast_identity for f in findings))

    def test_each_member_is_read_once(self):
        with mock.patch.object(fortify._Archive, 'read', autospec=True, side_effect=fortify._Archive.read) as read:
            parse('Fortify Scan', source_fpr(), 'scan.fpr')
        names = [call.args[1] for call in read.call_args_list]
        # audit.fvdl once to validate and once to parse (two readers), the index and the source once each.
        self.assertEqual(sorted(names), ['audit.fvdl', 'audit.fvdl', 'src-archive/0', 'src-archive/index.xml'])

    def test_a_member_over_the_limit_is_refused_before_it_is_read(self):
        raw = fx.read_fixture('Fortify Scan', 'real-defectdojo-hello-world.fpr')
        with mock.patch.object(fortify, 'FPR_MAX_MEMBER_BYTES', 1000), \
                mock.patch.object(zipfile.ZipFile, 'open', side_effect=AssertionError('read past the limit')):
            with self.assertRaises(ParseError) as ctx:
                parse('Fortify Scan', raw, 'scan.fpr')
        self.assertIn('above the limit of 1000', str(ctx.exception))

    def test_a_zip_bomb_source_member_is_refused(self):
        """3 MiB of zeros packs into a few KB. With a 1 MiB member limit the FPR is refused, not swallowed as
        a missing snippet."""
        raw = source_fpr(source=b'\0' * (3 * 1024 * 1024))
        self.assertLess(len(raw), 64 * 1024)
        with mock.patch.object(fortify, 'FPR_MAX_MEMBER_BYTES', 1024 * 1024):
            with self.assertRaises(ParseError) as ctx:
                parse('Fortify Scan', raw, 'scan.fpr')
        self.assertIn("'src-archive/0'", str(ctx.exception))

    def test_the_total_is_limited_too(self):
        limit = len(TWO_FINDINGS_FVDL) + len(INDEX_XML) + 10
        with mock.patch.object(fortify, 'FPR_MAX_TOTAL_BYTES', limit):
            with self.assertRaises(ParseError) as ctx:
                parse('Fortify Scan', source_fpr(), 'scan.fpr')
        self.assertIn(f'more than {limit} bytes in all', str(ctx.exception))

    def test_a_directory_that_claims_3_gib_is_refused_at_once(self):
        raw = _patch_central_sizes(source_fpr(), 'audit.fvdl', 3 * 1024 ** 3)
        with self.assertRaises(ParseError) as ctx:
            parse('Fortify Scan', raw, 'scan.fpr')
        self.assertIn('above the limit', str(ctx.exception))

    def test_a_member_larger_than_its_directory_entry_is_not_a_500(self):
        """zipfile stops at the stated size and the CRC fails: an unreadable archive, not an exception."""
        raw = _patch_central_sizes(source_fpr(), 'audit.fvdl', len(TWO_FINDINGS_FVDL) // 2)
        result = parse('Fortify Scan', raw, 'scan.fpr')
        self.assertIs(result.format_valid, False)
        self.assertTrue(result.diagnostics[0].startswith('unreadable ZIP archive'), result.diagnostics)


# ===========================================================================
# Part 1, end to end: the import reads what it can and closes nothing
# ===========================================================================

class ImportReadsWhatItCanTest(_ImportTestCase):

    def test_a_trivy_report_with_an_unreadable_value_imports_and_closes_nothing(self):
        """Before part 1 this reimport raised in the parser: the API answered 500 and nothing was recorded. A
        complete report without the second vulnerability would close it; this one closes nothing."""
        raw = fx.read_fixture('Trivy Scan', 'findings.json')
        self._import(raw, 'Trivy Scan', 'findings.json')
        before = self._active_uids()
        self.assertEqual(len(before), 5)

        doc = _Doc(raw, 'json')
        del doc.doc['Results'][0]['Vulnerabilities'][1]
        mutated = doc.with_value(('Results', 0, 'Vulnerabilities', 0, 'CVSS', 'nvd'), 5)
        result = self._import(mutated, 'Trivy Scan', 'findings.json', reimport=True)

        self._assert_incomplete(result, parsed=4, new=0, diagnostic='could not be read')
        self.assertEqual(self._active_uids(), before)

    def test_an_fpr_that_claims_too_much_is_refused_and_writes_nothing(self):
        from models import NativeFinding
        raw = _patch_central_sizes(source_fpr(), 'audit.fvdl', 3 * 1024 ** 3)
        with self.assertRaises(ParseError):
            self._import(raw, 'Fortify Scan', 'scan.fpr')
        self.db.session.rollback()
        self.assertEqual(self.db.session.query(NativeFinding).count(), 0)



# ===========================================================================
# Part 2, organizer decision 1: a UTF-8 byte order mark is ignored
# ===========================================================================

BOM = b'\xef\xbb\xbf'


def _text_fixtures():
    """(parser key, fixture, bytes) of every report fixture that is text. An FPR is a ZIP: no byte order mark
    starts one, and what a BOM in front of a ZIP would mean is not a question about a report."""
    for folder in identity_lock.fixture_folders():
        for name in fx.fixture_files(folder):
            raw = fx.read_fixture(folder, name)
            if raw[:4] != b'PK\x03\x04':
                yield folder, name, raw


def _signals(result):
    return (result.format_valid, result.scan_complete, result.may_close_old, list(result.diagnostics),
            dict(result.coverage))


def _identity_rows(key, result):
    """What the PARSE-10 lock holds per finding (tool id, hash, legacy hash, SAST identity, the hash inputs, tags
    and the other locked fields), as canonical JSON lines."""
    from services.dedup_service import DedupService
    dedup = DedupService(None)
    return identity_lock.build_entry(b'', result.findings, key, dedup, dedup.get_hash_fields(key), result)[1]


def _universal(case):
    """(custom parser, report bytes, report name) of one custom-parser fixture case."""
    from services.parsers.universal import UniversalParser
    directory = os.path.join(identity_lock.UNIVERSAL_ROOT, case)
    with open(os.path.join(directory, identity_lock.DEFINITION_FILE), 'rb') as fh:
        definition = types.SimpleNamespace(is_active=True, **json.loads(fh.read()))
    name = next(n for n in os.listdir(directory) if n != identity_lock.DEFINITION_FILE)
    with open(os.path.join(directory, name), 'rb') as fh:
        return UniversalParser(definition), fh.read(), name


class WithoutBomTest(unittest.TestCase):

    def test_one_leading_bom_is_taken_off_bytes_and_text(self):
        from services.parsers.base import UTF8_BOM, without_bom
        self.assertEqual(UTF8_BOM, BOM)
        self.assertEqual(without_bom(BOM + b'[1]'), b'[1]')
        self.assertEqual(without_bom(bytearray(BOM + b'[1]')), bytearray(b'[1]'))
        self.assertEqual(without_bom('\ufeff[1]'), '[1]')

    def test_only_one_and_only_at_the_start(self):
        from services.parsers.base import without_bom
        self.assertEqual(without_bom(BOM + BOM + b'[1]'), BOM + b'[1]')
        self.assertEqual(without_bom('\ufeff\ufeff[1]'), '\ufeff[1]')
        for untouched in (b' ' + BOM + b'[1]', b'[1]' + BOM, b'', b'[1]', BOM[:2] + b'[1]', ' \ufeff[1]', '', '[1]'):
            with self.subTest(untouched=untouched):
                self.assertEqual(without_bom(untouched), untouched)

    def test_what_is_not_bytes_or_text_is_returned_as_it_is(self):
        from services.parsers.base import without_bom
        for value in (None, 5, [BOM]):
            self.assertEqual(without_bom(value), value)

    def test_the_shared_readers_ignore_a_bom_in_bytes_and_in_a_text_stream(self):
        from services.parsers.base import load_json_report, load_json_report_counted, read_text, read_text_counted
        for stream in (io.BytesIO(BOM + b'[1, "\xc3\xa9"]'), io.StringIO('\ufeff[1, "\u00e9"]')):
            with self.subTest(stream=type(stream).__name__):
                self.assertEqual(read_text(stream), '[1, "\u00e9"]')
                stream.seek(0)
                self.assertEqual(read_text_counted(stream), ('[1, "\u00e9"]', 0))
                stream.seek(0)
                self.assertEqual(load_json_report(stream), ([1, '\u00e9'], []))
                stream.seek(0)
                self.assertEqual(load_json_report_counted(stream), ([1, '\u00e9'], [], 0))
        # The BOM is not a byte the decode replaced.
        self.assertEqual(read_text_counted(io.BytesIO(BOM + b'a\xffb'))[1], 1)


class Utf8BomTest(unittest.TestCase):
    """A report that starts with a UTF-8 byte order mark reads as the report without it.

    RFC 8259 (section 8.1) forbids a writer to put one in front of JSON and lets a reader ignore it, and Windows
    tools write one (PowerShell's `Out-File`, Notepad). Trivy, CycloneDX, Gitleaks and every other JSON parser
    refused such a report ("Unexpected UTF-8 BOM"), Dependency-Check called it "neither JSON nor XML", and a
    Trufflehog report lost the finding on its first line without a word. Exactly one mark is ignored, at the
    very start, and `parse` and `describe_report` read the same bytes.
    """

    def test_a_bom_in_front_of_any_text_fixture_changes_nothing(self):
        checked = 0
        for key, name, raw in _text_fixtures():
            with self.subTest(parser=key, fixture=name):
                plain, marked = parse(key, raw, name), parse(key, BOM + raw, name)
                self.assertEqual(_signals(marked), _signals(plain))
                self.assertEqual(uids(marked), uids(plain))
                self.assertEqual(_identity_rows(key, marked), _identity_rows(key, plain))
                self.assertEqual([asdict(f) for f in marked.findings], [asdict(f) for f in plain.findings])
            checked += 1
        self.assertGreater(checked, 120)

    def test_parse_alone_reads_what_describe_report_accepts(self):
        """`parse_report` calls `parse` for a report `describe_report` accepted; the two read the file each in
        its own way, so each is held to the mark separately. Dependency-Check's `parse` sent a JSON report that
        starts with a mark down its XML branch."""
        def read(key, raw, name):
            try:
                return 'read', [asdict(f) for f in _predefined_parsers()[key].parse(io.BytesIO(raw), name)]
            except ParseError:
                return 'refused', None

        for key, name, raw in _text_fixtures():
            with self.subTest(parser=key, fixture=name):
                self.assertEqual(read(key, BOM + raw, name), read(key, raw, name))

    def test_a_trufflehog_report_keeps_the_finding_on_its_first_line(self):
        raw = fx.read_fixture(TRUFFLEHOG, 'findings.jsonl')
        self.assertEqual(len(parse(TRUFFLEHOG, BOM + raw, 'findings.jsonl').findings),
                         len(parse(TRUFFLEHOG, raw, 'findings.jsonl').findings))
        self.assertEqual(len(parse(TRUFFLEHOG, raw, 'findings.jsonl').findings), 2)

    # JSON and XML parsers, one report each; a second mark is text, which each refuses as it refuses any stray
    # character. (ZAP reads its text back through the XML parser, which would take a second mark for the first.)
    TWICE = (('Trivy Scan', 'findings.json'), ('Snyk Scan', 'findings.json'), ('SARIF', 'findings.sarif'),
             ('OSV Scan', 'findings.json'), ('CycloneDX SBOM', 'findings.json'), ('Gitleaks Scan', 'findings.json'),
             ('Dependency Check Scan', 'findings.json'), ('Dependency Check Scan', 'findings-xml.xml'),
             ('Fortify Scan', 'findings.fvdl'), ('Burp Scan', 'findings.xml'), ('ZAP Scan', 'findings.xml'))

    def test_exactly_one_bom_is_ignored(self):
        for key, name in self.TWICE:
            raw = fx.read_fixture(key, name)
            with self.subTest(parser=key, fixture=name):
                self.assertTrue(parse(key, BOM + raw, name).findings)
                twice = parse(key, BOM + BOM + raw, name)
                self.assertIs(twice.format_valid, False)
                self.assertEqual((twice.findings, twice.may_close_old), ([], False))

    def test_dependency_check_parse_refuses_a_second_mark_with_its_own_error(self):
        for name in ('findings.json', 'findings-xml.xml'):
            with self.subTest(fixture=name), self.assertRaises(ParseError):
                _predefined_parsers()['Dependency Check Scan'].parse(
                    io.BytesIO(BOM + BOM + fx.read_fixture('Dependency Check Scan', name)), name)

    def test_a_bom_does_not_hide_a_bad_byte(self):
        """The mark is taken off before the decode, so a byte the decode replaces is still counted: the report
        is read, is not complete, and `parse` does not refuse what `describe_report` accepted."""
        for key, name in (('Trivy Scan', 'findings.json'), ('Snyk Scan', 'findings.json'),
                          ('SARIF', 'findings.sarif'), ('OSV Scan', 'findings.json'),
                          ('Dependency Check Scan', 'findings.json'), ('CycloneDX SBOM', 'findings.json'),
                          ('Gitleaks Scan', 'findings.json')):
            raw = fx.read_fixture(key, name)
            damaged = BOM + in_last_string_value(raw)
            with self.subTest(parser=key, fixture=name):
                result = parse(key, damaged, name)
                self.assertEqual((result.format_valid, result.scan_complete, result.may_close_old),
                                 (True, None, False))
                self.assertIn(undecodable_diagnostic(1), result.diagnostics)
                # The byte may sit in a name that is part of a finding's identity (the plan's `affects`), so the
                # findings are counted, not compared: that is why such a report closes nothing.
                self.assertEqual(len(result.findings), len(parse(key, raw, name).findings))
                self.assertEqual(len(_predefined_parsers()[key].parse(io.BytesIO(damaged), name)),
                                 len(result.findings))

    def test_a_custom_json_parser_ignores_a_bom_and_a_custom_xml_parser_already_did(self):
        for case in ('json-jsonpath', 'xml-xpath'):
            parser, raw, name = _universal(case)
            with self.subTest(case=case):
                plain, marked = parser.parse_report(io.BytesIO(raw), name), parser.parse_report(io.BytesIO(BOM + raw), name)
                self.assertTrue(plain.findings)
                self.assertEqual(_signals(marked), _signals(plain))
                self.assertEqual([asdict(f) for f in marked.findings], [asdict(f) for f in plain.findings])

    def test_a_custom_csv_parser_keeps_the_mark_in_its_first_column_name(self):
        """Not changed on purpose, and pinned so that changing it takes a decision: a BOM in a CSV is part of the
        first header (`\\ufeffId`), so the column a definition maps as `Id` is not found and the findings have no tool
        id. Reading the mark away would give them one: new identities for every such import. Only JSON has the rule
        that a reader may ignore the mark."""
        parser, raw, name = _universal('csv-dictreader')
        plain = parser.parse_report(io.BytesIO(raw), name)
        marked = parser.parse_report(io.BytesIO(BOM + raw), name)
        self.assertEqual([f.unique_id_from_tool for f in plain.findings], ['C-1', 'C-2', 'C-3', 'C-4'])
        self.assertEqual([f.unique_id_from_tool for f in marked.findings], ['', '', '', ''])


class ImportIgnoresABomTest(_ImportTestCase):
    """End to end: a Dependency-Check report with a mark imports and reimports like the one without it."""

    def test_a_report_with_a_bom_is_imported_and_a_complete_one_closes(self):
        name = 'findings.json'
        raw = fx.read_fixture('Dependency Check Scan', name)
        first = self._import(BOM + raw, 'Dependency Check Scan', name)
        self.assertEqual((first.status, first.findings_parsed > 0, first.findings_new), ('ok', True, first.findings_parsed))
        opened = self._active_uids()
        self.assertEqual(len(opened), first.findings_parsed)

        doc = _Doc(raw, 'json')
        del doc.doc['dependencies'][0]['vulnerabilities'][0]
        second = self._import(BOM + doc.dumps(), 'Dependency Check Scan', name, reimport=True)
        self.assertEqual((second.status, second.findings_closed), ('ok', 1))
        self.assertEqual(len(self._active_uids()), len(opened) - 1)



# ===========================================================================
# Part 2, organizer decision 2: an FPR's source index that cannot be read is said so
# ===========================================================================

def fpr_with_corrupt_member(corrupt, members):
    """An FPR in which member `corrupt` is stored, not compressed, with one byte changed: its CRC no longer matches."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as zf:
        for name, data in members:
            zf.writestr(name, data, compress_type=zipfile.ZIP_STORED if name == corrupt else zipfile.ZIP_DEFLATED)
    archive = bytearray(out.getvalue())
    archive[archive.index(dict(members)[corrupt])] ^= 0x01
    return bytes(archive)


class NoteDiagnosticTest(unittest.TestCase):
    """`note_diagnostic`: a line a parse adds to the report's diagnostics that says nothing about completeness."""

    class _Notes(BaseScanParser):
        def describe_report(self, file_obj, filename):
            return True, True, ['from describe_report'], {}

        def parse(self, file_obj, filename):
            from services.parsers.base import note_diagnostic
            note_diagnostic('a note')
            note_diagnostic('a note')
            note_diagnostic('another\x00 note ' + 'x' * 1000)
            return []

    def test_a_note_reaches_the_result_once_and_completeness_is_what_it_was(self):
        result = self._Notes().parse_report(io.BytesIO(b'{}'), 'r.json')
        self.assertEqual((result.format_valid, result.scan_complete, result.may_close_old), (True, True, True))
        self.assertEqual(result.diagnostics[:2], ['from describe_report', 'a note'])
        self.assertEqual(len(result.diagnostics), 3)

    def test_a_note_is_printable_and_bounded(self):
        last = self._Notes().parse_report(io.BytesIO(b'{}'), 'r.json').diagnostics[-1]
        self.assertTrue(last.startswith('another? note xxx'))
        self.assertLessEqual(len(last), 400)
        self.assertTrue(last.isprintable())

    def test_outside_parse_report_a_note_is_dropped_without_an_error(self):
        from services.parsers.base import note_diagnostic
        note_diagnostic('nobody collects this')
        self.assertEqual(self._Notes().parse(io.BytesIO(b'{}'), 'r.json'), [])

    def test_a_read_problem_keeps_its_own_diagnostic_and_the_note_follows_it(self):
        from services.parsers.base import note_unreadable

        class Both(self._Notes):
            def parse(self, file_obj, filename):
                note_unreadable('x', 5, 'text')
                return super().parse(file_obj, filename)

        result = Both().parse_report(io.BytesIO(b'{}'), 'r.json')
        self.assertIsNone(result.scan_complete)
        self.assertIn('1 value could not be read', result.diagnostics[1])
        self.assertEqual(result.diagnostics[2], 'a note')


class SourceIndexUnreadableTest(unittest.TestCase):
    """An FPR's `src-archive/index.xml` names the source files behind the code snippets. When it could not be read
    the parse swallowed the error: the findings came back, without their snippets and without the code line their
    SAST-05 identity is made of, and nothing said so. The findings are still kept and the report is as complete as
    it was; the import now carries one line that says what is missing."""

    BAD_INDEXES = {
        'not well-formed XML': b'<index><entry key="src/Repo.java">src-archive/0</entry>',
        'an entity declaration': b'<!DOCTYPE index [<!ENTITY x "y">]><index><entry key="src/Repo.java">src-archive/0</entry></index>',
        'not XML at all': b'\x00\x01 not xml',
    }

    def _fpr(self, index):
        return fpr([('audit.fvdl', TWO_FINDINGS_FVDL), ('src-archive/index.xml', index), ('src-archive/0', SOURCE)])

    def _assert_named(self, bad, good):
        self.assertEqual(uids(bad), uids(good))
        self.assertEqual((bad.format_valid, bad.scan_complete, bad.may_close_old),
                         (good.format_valid, good.scan_complete, good.may_close_old))
        lines = [d for d in bad.diagnostics if 'src-archive/index.xml' in d]
        self.assertEqual(lines, bad.diagnostics)
        self.assertEqual(len(lines), 1)
        self.assertIn('could not be read', lines[0])
        self.assertIn('source snippets and SAST-05 relocation data', lines[0])
        self.assertTrue(lines[0].endswith('are missing for this import'), lines[0])
        # What is missing is what the line says: the snippet. The finding itself is the same.
        self.assertIn('Vulnerable Code', good.findings[0].description)
        self.assertNotIn('Vulnerable Code', bad.findings[0].description)
        self.assertEqual([f.line for f in bad.findings], [f.line for f in good.findings])

    def test_the_findings_are_kept_the_report_is_as_complete_as_it_was_and_the_import_is_told(self):
        good = parse('Fortify Scan', source_fpr(), 'scan.fpr')
        self.assertEqual((good.diagnostics, good.may_close_old), ([], True))
        for label, index in self.BAD_INDEXES.items():
            with self.subTest(index=label):
                self._assert_named(parse('Fortify Scan', self._fpr(index), 'scan.fpr'), good)

    def test_an_index_whose_member_cannot_be_unpacked_is_named_too(self):
        members = [('audit.fvdl', TWO_FINDINGS_FVDL), ('src-archive/index.xml', INDEX_XML), ('src-archive/0', SOURCE)]
        bad = parse('Fortify Scan', fpr_with_corrupt_member('src-archive/index.xml', members), 'scan.fpr')
        self._assert_named(bad, parse('Fortify Scan', source_fpr(), 'scan.fpr'))
        self.assertIn('Bad CRC-32', bad.diagnostics[0])

    def test_an_fpr_without_a_source_bundle_has_nothing_to_say(self):
        """No index at all is how an FPR exported without sources looks; that is not a failure to read one."""
        for members in ([('audit.fvdl', TWO_FINDINGS_FVDL)], [('audit.fvdl', TWO_FINDINGS_FVDL), ('src-archive/0', SOURCE)]):
            with self.subTest(members=[name for name, _ in members]):
                self.assertEqual(parse('Fortify Scan', fpr(members), 'scan.fpr').diagnostics, [])

    def test_an_index_over_the_archive_limit_is_still_refused_not_noted(self):
        padded = INDEX_XML + b'<!-- ' + b'x' * 4000 + b' -->'
        with mock.patch.object(fortify, 'FPR_MAX_MEMBER_BYTES', len(TWO_FINDINGS_FVDL) + 10):
            with self.assertRaises(ParseError) as ctx:
                parse('Fortify Scan', self._fpr(padded), 'scan.fpr')
        self.assertIn("'src-archive/index.xml'", str(ctx.exception))


class ImportSaysWhenTheSourceIndexIsUnreadableTest(_ImportTestCase):

    def test_the_import_keeps_its_findings_closes_as_before_and_carries_the_line(self):
        self._import(source_fpr(), 'Fortify Scan', 'scan.fpr')
        self.assertEqual(self._active_uids(), ['PARSE09-0001', 'PARSE09-0002'])

        first_only = fpr([('audit.fvdl', _fvdl(b'')), ('src-archive/index.xml', b'<index>'), ('src-archive/0', SOURCE)])
        result = self._import(first_only, 'Fortify Scan', 'scan.fpr', reimport=True)

        # A complete report: what it no longer names closes, as it would with a readable index.
        self.assertEqual((result.status, result.findings_parsed, result.findings_closed, result.findings_new),
                         ('ok', 1, 1, 0))
        self.assertIn('src-archive/index.xml could not be read', result.diagnostics)
        self.assertIn('missing for this import', result.diagnostics)
        self.assertEqual(self._active_uids(), ['PARSE09-0001'])


# ===========================================================================
# Part 2 follow-up: a source file of the FPR that cannot be read is said so too
# ===========================================================================

#: The two findings of `TWO_FINDINGS_FVDL` in two files, and the source bundle that holds them.
TWO_FILES_FVDL = TWO_FINDINGS_FVDL.replace(b'path="src/Repo.java" line="12"', b'path="src/Other.java" line="12"')
TWO_FILES_INDEX = (b'<index><entry key="src/Repo.java">src-archive/0</entry>'
                   b'<entry key="src/Other.java">src-archive/1</entry></index>')
OTHER_SOURCE = b''.join(b'other %d\n' % n for n in range(1, 40))
TWO_FILES_MEMBERS = [('audit.fvdl', TWO_FILES_FVDL), ('src-archive/index.xml', TWO_FILES_INDEX),
                     ('src-archive/0', SOURCE), ('src-archive/1', OTHER_SOURCE)]


def fpr_with_corrupt_members(corrupt, members):
    """`fpr_with_corrupt_member` for several members: each of `corrupt` is stored and has one byte changed."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as zf:
        for name, data in members:
            zf.writestr(name, data, compress_type=zipfile.ZIP_STORED if name in corrupt else zipfile.ZIP_DEFLATED)
    archive = bytearray(out.getvalue())
    for name in corrupt:
        archive[archive.index(dict(members)[name])] ^= 0x01
    return bytes(archive)


class SourceMemberUnreadableTest(unittest.TestCase):
    """`fortify._archive_lines` swallowed the error of a source member it could not read: that file simply had no
    snippet, and no line of its own for the SAST-05 identity, and nothing said so. The findings are still kept and the
    report is as complete as it was (it is one member, not the report); the import carries one line that counts them."""

    def _good(self):
        good = parse('Fortify Scan', fpr(TWO_FILES_MEMBERS), 'scan.fpr')
        self.assertEqual((good.diagnostics, good.may_close_old), ([], True))
        return good

    def _assert_counted(self, bad, good, members):
        self.assertEqual(uids(bad), uids(good))
        self.assertEqual((bad.format_valid, bad.scan_complete, bad.may_close_old),
                         (good.format_valid, good.scan_complete, good.may_close_old))
        self.assertEqual([f.line for f in bad.findings], [f.line for f in good.findings])
        self.assertEqual(len(bad.diagnostics), 1, bad.diagnostics)
        line = bad.diagnostics[0]
        noun = 'member' if members == 1 else 'members'
        self.assertTrue(line.startswith(f'{members} src-archive {noun} could not be read ('), line)
        self.assertIn('source snippets and SAST-05 relocation data for the files they hold are missing for this import',
                      line)
        self.assertLessEqual(len(line), 400)
        return line

    def test_one_unreadable_member_is_counted_and_the_other_files_keep_their_snippets(self):
        good = self._good()
        bad = parse('Fortify Scan', fpr_with_corrupt_members(['src-archive/1'], TWO_FILES_MEMBERS), 'scan.fpr')
        line = self._assert_counted(bad, good, 1)
        self.assertIn('Bad CRC-32', line)
        self.assertIn('Vulnerable Code', bad.findings[0].description, 'src/Repo.java is fine')
        self.assertNotIn('Vulnerable Code', bad.findings[1].description)
        self.assertTrue(all(f.sast_identity for f in good.findings))
        self.assertEqual(bad.findings[0].sast_identity, good.findings[0].sast_identity)

    def test_two_unreadable_members_are_one_line_that_says_two(self):
        good = self._good()
        bad = parse('Fortify Scan',
                    fpr_with_corrupt_members(['src-archive/0', 'src-archive/1'], TWO_FILES_MEMBERS), 'scan.fpr')
        self._assert_counted(bad, good, 2)
        self.assertTrue(all('Vulnerable Code' not in f.description for f in bad.findings))

    def test_findings_in_one_unreadable_file_count_it_once(self):
        """Both findings of `source_fpr()` are in src/Repo.java: one member, however many findings name it."""
        members = [('audit.fvdl', TWO_FINDINGS_FVDL), ('src-archive/index.xml', INDEX_XML), ('src-archive/0', SOURCE)]
        good = parse('Fortify Scan', fpr(members), 'scan.fpr')
        bad = parse('Fortify Scan', fpr_with_corrupt_member('src-archive/0', members), 'scan.fpr')
        self._assert_counted(bad, good, 1)
        self.assertEqual(len(bad.findings), 2)

    def test_the_same_member_named_by_two_paths_is_counted_once(self):
        index = (b'<index><entry key="src/Repo.java">src-archive/0</entry>'
                 b'<entry key="src/Other.java">src-archive/0</entry></index>')
        members = [('audit.fvdl', TWO_FILES_FVDL), ('src-archive/index.xml', index), ('src-archive/0', SOURCE)]
        bad = parse('Fortify Scan', fpr_with_corrupt_member('src-archive/0', members), 'scan.fpr')
        self.assertEqual(len(bad.diagnostics), 1)
        self.assertTrue(bad.diagnostics[0].startswith('1 src-archive member could not be read ('), bad.diagnostics)

    def test_a_member_the_index_names_that_is_not_in_the_archive_is_not_a_failure_to_read(self):
        """An FPR exported without (all of) its sources names members it does not hold: that is not an error."""
        index = b'<index><entry key="src/Repo.java">src-archive/9</entry></index>'
        members = [('audit.fvdl', TWO_FINDINGS_FVDL), ('src-archive/index.xml', index)]
        self.assertEqual(parse('Fortify Scan', fpr(members), 'scan.fpr').diagnostics, [])

    def test_a_member_no_finding_needs_is_never_looked_up_so_it_is_not_counted(self):
        """The count is of the members the parse needed and could not unpack, not of everything damaged in the archive."""
        only_repo = TWO_FINDINGS_FVDL        # both findings in src/Repo.java; src-archive/1 is damaged and unused
        members = [('audit.fvdl', only_repo), ('src-archive/index.xml', TWO_FILES_INDEX), ('src-archive/0', SOURCE),
                   ('src-archive/1', OTHER_SOURCE)]
        result = parse('Fortify Scan', fpr_with_corrupt_members(['src-archive/1'], members), 'scan.fpr')
        self.assertEqual(result.diagnostics, [])

    def test_no_line_when_everything_reads(self):
        self.assertEqual(parse('Fortify Scan', fpr(TWO_FILES_MEMBERS), 'scan.fpr').diagnostics, [])
        self.assertEqual(parse('Fortify Scan', source_fpr(), 'scan.fpr').diagnostics, [])

    def test_the_line_is_added_to_what_the_index_says_when_both_fail(self):
        members = [('audit.fvdl', TWO_FINDINGS_FVDL), ('src-archive/index.xml', b'<index>'), ('src-archive/0', SOURCE)]
        bad = parse('Fortify Scan', fpr_with_corrupt_member('src-archive/0', members), 'scan.fpr')
        self.assertEqual(len(bad.diagnostics), 1, 'no index, so no member is ever looked up: only the index is named')
        self.assertIn('src-archive/index.xml could not be read', bad.diagnostics[0])

    def test_a_member_over_the_archive_limit_is_still_refused_not_counted(self):
        with mock.patch.object(fortify, 'FPR_MAX_MEMBER_BYTES', len(TWO_FILES_FVDL) + 10):
            with self.assertRaises(ParseError) as ctx:
                parse('Fortify Scan', fpr(TWO_FILES_MEMBERS[:3] + [('src-archive/1', b'x' * 4000)]), 'scan.fpr')
        self.assertIn("'src-archive/1'", str(ctx.exception))

    def test_a_direct_parse_outside_parse_report_drops_the_note_without_an_error(self):
        raw = fpr_with_corrupt_members(['src-archive/1'], TWO_FILES_MEMBERS)
        self.assertEqual(len(FortifyParser().parse(io.BytesIO(raw), 'scan.fpr')), 2)


class ImportCountsTheUnreadableSourceMembersTest(_ImportTestCase):

    def test_the_import_keeps_its_findings_closes_as_before_and_carries_the_line(self):
        self._import(fpr(TWO_FILES_MEMBERS), 'Fortify Scan', 'scan.fpr')
        self.assertEqual(self._active_uids(), ['PARSE09-0001', 'PARSE09-0002'])

        # The report names the first finding only, and the member of its file is the unreadable one (a member no finding
        # of the report needs is never looked up, so it is not counted).
        first_only = fpr_with_corrupt_members(
            ['src-archive/0'], [('audit.fvdl', _fvdl(b'')), ('src-archive/index.xml', TWO_FILES_INDEX),
                                ('src-archive/0', SOURCE), ('src-archive/1', OTHER_SOURCE)])
        result = self._import(first_only, 'Fortify Scan', 'scan.fpr', reimport=True)

        # A complete report: what it no longer names closes, as it would with every member readable.
        self.assertEqual((result.status, result.findings_parsed, result.findings_closed, result.findings_new),
                         ('ok', 1, 1, 0))
        self.assertIn('1 src-archive member could not be read', result.diagnostics)
        self.assertIn('missing for this import', result.diagnostics)
        self.assertEqual(self._active_uids(), ['PARSE09-0001'])


# ===========================================================================
# Part 2, organizer decision 3: a bare FVDL is read the way it declares, by both steps
# ===========================================================================

class BareFvdlDecodingTest(unittest.TestCase):
    """`describe_report` gave the XML parser a bare FVDL's bytes and `parse` a copy decoded as UTF-8 with what is
    not UTF-8 dropped. For a UTF-8 FVDL the two are the same bytes (every FVDL fixture and the local real reports
    declare UTF-8: no finding moved, the plan has the measurement); the two differed only for an FVDL whose bytes are
    not UTF-8. Both give the XML parser the bytes as they are now."""

    def test_an_iso_8859_1_fvdl_is_read_with_its_characters(self):
        parser = FortifyParser()
        self.assertEqual(parser.describe_report(io.BytesIO(FVDL_LATIN1_CAFE), 'audit.fvdl')[:2], (True, True))
        result = report(parser, FVDL_LATIN1_CAFE, 'audit.fvdl')
        self.assertEqual(([f.file_path for f in result.findings], uids(result), result.may_close_old),
                         (['src/Caf\u00e9.java'], ['PARSE09-0001'], True))
        # The tool's own id (the InstanceID) is what a reimport matches on: the same with the character or without it.
        self.assertEqual(uids(report(parser, FVDL_LATIN1_CLEAN, 'audit.fvdl')), uids(result))

    def test_a_utf_8_fvdl_is_read_as_it_always_was(self):
        result = report(FortifyParser(), FVDL_UTF8_CAFE, 'audit.fvdl')
        self.assertEqual(([f.file_path for f in result.findings], uids(result)), (['src/Caf\u00e9.java'], ['PARSE09-0001']))
        self.assertEqual(len(report(FortifyParser(), FVDL_UTF8_CLEAN, 'audit.fvdl').findings), 1)

    def test_an_fvdl_that_is_not_what_it_declares_is_refused_by_both_steps(self):
        parser = FortifyParser()
        self.assertIs(parser.describe_report(io.BytesIO(FVDL_UTF8_STRAY_BYTE), 'audit.fvdl')[0], False)
        with self.assertRaises(ParseError):
            parser.parse(io.BytesIO(FVDL_UTF8_STRAY_BYTE), 'audit.fvdl')
        self.assertIs(report(parser, FVDL_UTF8_STRAY_BYTE, 'audit.fvdl').format_valid, False)

    def test_parse_and_describe_report_agree_on_a_bare_fvdl_whatever_its_bytes(self):
        parser = FortifyParser()
        for label, raw in (('ISO-8859-1', FVDL_LATIN1_CAFE), ('ISO-8859-1 comment', FVDL_LATIN1_COMMENT),
                           ('UTF-8', FVDL_UTF8_CAFE), ('stray byte', FVDL_UTF8_STRAY_BYTE),
                           ('bad byte first', BAD + FVDL_UTF8_CLEAN), ('a BOM', BOM + FVDL_UTF8_CLEAN),
                           ('two BOMs', BOM + BOM + FVDL_UTF8_CLEAN), ('not XML', b'plain text'),
                           ('UTF-16', b'\xff\xfe' + FVDL_UTF8_CLEAN.decode('ascii').replace('UTF-8', 'UTF-16').encode('utf-16-le'))):
            with self.subTest(label):
                format_valid = parser.describe_report(io.BytesIO(raw), 'audit.fvdl')[0]
                try:
                    findings = parser.parse(io.BytesIO(raw), 'audit.fvdl')
                except ParseError:
                    self.assertIs(format_valid, False)
                else:
                    self.assertIsNot(format_valid, False)
                    self.assertEqual(len(findings), 1)

    def test_a_real_fpr_member_read_as_a_bare_fvdl_gives_the_fpr_findings(self):
        """The FPR path already handed the XML parser the member's bytes; the bare path now does the same, so the
        two give one answer for one FVDL."""
        raw = fx.read_fixture('Fortify Scan', 'real-defectdojo-hello-world.fpr')
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            fvdl = zf.read(next(n for n in zf.namelist() if n.endswith('.fvdl')))
        bare = FortifyParser().parse(io.BytesIO(fvdl), 'audit.fvdl')
        from_fpr = FortifyParser().parse(io.BytesIO(raw), 'scan.fpr')
        self.assertEqual(len(bare), 4)
        self.assertEqual([asdict(f) for f in bare], [asdict(f) for f in from_fpr])



# ===========================================================================
# Part 2, organizer decision 4: two more patterns that were quadratic
# ===========================================================================

# Dependency-Check's fix statements as they were before part 2 (owasp_dep_check.py), for comparison: each opening
# was followed by `.+?(?=\.\s|\.+$|$)`.
_OLD_SENTENCE_END = r'.+?(?=\.\s|\.+$|$)'
_FIX_STATEMENT_OPENINGS = (
    r'(?:this(?:\s+(?:issue|vulnerability|flaw|bug))?\s+)?(?:is\s+|has been\s+)?(?:fixed|patched|resolved) in\b',
    r'(?:all\s+)?users?\s+(?:is|are|should be|should)\s+advised to upgrade\b',
    r'users?\s+should upgrade\b',
    r'upgrad(?:e|ing)\s+to\b',
    r'\bversions?\s+v?\d[\w.+-]*(?:(?:\s*(?:,\s*and|,|&)\s*|\s+and\s*|and\s+)v?\d[\w.+-]*)*\s+'
    r'(?:patch|fix|resolve|address|correct)(?:es|ed)?\b',
)
_OLD_FIX_STATEMENT_PATTERNS = [re.compile(opening + _OLD_SENTENCE_END, re.IGNORECASE)
                               for opening in _FIX_STATEMENT_OPENINGS]
#: One text that opens each statement.
_FIX_STATEMENT_TEXTS = ('fixed in', 'all users are advised to upgrade', 'users should upgrade', 'upgrade to',
                        'Versions 1.2 and 3.4 patch')


def _match_of(pattern, text):
    match = pattern.search(text)
    return (match.span(), match.group(0)) if match else None


class DependencyCheckSentenceEndTest(unittest.TestCase):
    """The end of a fix statement, `.+?(?=\\.\\s|\\.+$|$)`, looked ahead to the end of a run of dots from every dot
    of the run: 10,000 dots took 0.17 s and 100,000 took 19 s. A run of dots is taken in one step now."""

    TOKENS = ('fixed in', 'patched in', 'this issue is resolved in', 'users should upgrade', 'upgrading to',
              'all users are advised to upgrade', 'version', 'versions', '1.2', '3', '4.1.135.Final', ' and ', ',',
              ' ', '  ', '\n', '\n\n', '\t', '.', '..', '...', '. ', '.\n', 'patch', 'fixes', 'x', 'the', 'issue',
              '\u00a0', '\u2028', '\r', 'a', '1', '.\u00a0', '.\t')

    def test_each_pattern_is_the_old_opening_with_another_end(self):
        """What the tests below compare is the statement's END: the opening is the one the test holds. An opening
        changed on purpose (a new phrase) is changed in `_FIX_STATEMENT_OPENINGS` too, and this test says so."""
        self.assertEqual(len(_FIX_STATEMENT_OPENINGS), len(owasp_dep_check._FIX_STATEMENT_PATTERNS))
        for opening, new in zip(_FIX_STATEMENT_OPENINGS, owasp_dep_check._FIX_STATEMENT_PATTERNS):
            self.assertTrue(new.pattern.startswith(opening), new.pattern)
            self.assertEqual(new.flags, re.IGNORECASE | re.UNICODE)

    def _assert_same_matches(self, text):
        for index, (old, new) in enumerate(zip(_OLD_FIX_STATEMENT_PATTERNS, owasp_dep_check._FIX_STATEMENT_PATTERNS)):
            now, before = _match_of(new, text), _match_of(old, text)
            if now != before:
                self.fail(f'pattern {index} on {text!r}: {now} instead of {before}')

    def test_every_pattern_matches_what_it_matched_on_generated_text(self):
        rng = random.Random(20260930)
        for _ in range(20000):
            self._assert_same_matches(generated(rng, self.TOKENS, 16))

    def test_every_pattern_matches_what_it_matched_at_every_ending_of_a_statement(self):
        """Each statement, followed by every text of up to six characters made of dot, letter, space and line
        break (5,461 of them), with and without a line break after it."""
        import itertools
        for statement in _FIX_STATEMENT_TEXTS:
            for length in range(7):
                for tail in itertools.product('.a \n', repeat=length):
                    text = statement + ''.join(tail)
                    self._assert_same_matches(text)
                    self._assert_same_matches(text + '\n')

    def test_a_statement_is_still_read_where_it_was(self):
        for description, expected in (
                ('Upgrade to version 2.0.1. Other text.', 'Upgrade to version 2.0.1'),
                ('This issue is fixed in 1.2.3...', 'This issue is fixed in 1.2.3'),
                ('Users should upgrade to 4.5.\n\nMore text.', 'Users should upgrade to 4.5'),
                # No full stop before a paragraph break: the statement has no end, so it is not one. As it was.
                ('Users should upgrade to 4.5\n\nMore text.', ''),
                ('Versions 4.1.135.Final and 4.2.15.Final patch the issue. Upgrade.',
                 'Versions 4.1.135.Final and 4.2.15.Final patch the issue')):
            with self.subTest(description=description):
                self.assertEqual(owasp_dep_check.extract_mitigation_from_description(description), expected)

    def test_a_long_run_of_dots_takes_linear_time(self):
        for pattern, statement in zip(owasp_dep_check._FIX_STATEMENT_PATTERNS, _FIX_STATEMENT_TEXTS):
            for label, text in (('dots, then a letter', statement + ' ' + '.' * HUNDRED_KB + 'x'),
                                ('dots and a full stop, then a letter', statement + ' ' + '.' * HUNDRED_KB + '. x'),
                                ('dots to the end', statement + ' ' + '.' * HUNDRED_KB),
                                ('dots, then a paragraph break', statement + ' ' + '.' * HUNDRED_KB + '\n\nx'),
                                ('dots and letters', statement + ' ' + '.a' * (HUNDRED_KB // 2))):
                with self.subTest(statement=statement, text=label):
                    _match, seconds = timed(pattern.search, text)
                    self.assertLess(seconds, TIME_LIMIT)

    def test_a_description_that_is_one_long_run_of_dots_is_read_quickly(self):
        for statement in _FIX_STATEMENT_TEXTS:
            with self.subTest(statement=statement):
                _result, seconds = timed(owasp_dep_check.extract_mitigation_from_description,
                                         statement + ' ' + '.' * HUNDRED_KB + 'x')
                self.assertLess(seconds, TIME_LIMIT)

    def test_a_report_with_such_a_description_parses_quickly(self):
        doc = _Doc(fx.read_fixture('Dependency Check Scan', 'findings.json'), 'json')
        raw = doc.with_value(('dependencies', 0, 'vulnerabilities', 0, 'description'),
                             'This issue is fixed in ' + '.' * HUNDRED_KB + 'x')
        result, seconds = timed(parse, 'Dependency Check Scan', raw, 'findings.json')
        self.assertEqual(len(result.findings), 2)
        self.assertLess(seconds, 2 * TIME_LIMIT)


def _old_rule_title(rule_id, cwe_labels=(), fallback=''):
    """`sast_common.rule_title` as it was before part 2: the parentheses of a CWE name went through a regex."""
    from services.parsers import sast_common
    cwe_id, cwe_name = '', ''
    for label in cwe_labels or ():
        match = sast_common._CWE_LABEL_RE.match(str(label).strip())
        if match:
            cwe_id = str(int(match.group(1)))
            full = match.group(2).strip()
            quoted = re.search(r"\('([^']+)'\)", full)
            cwe_name = quoted.group(1).strip() if quoted else re.sub(r"\(.*?\)", "", full).strip()
            break
        if not cwe_id:
            cwe_id = sast_common.cwe_number(label)

    parts = [p for p in str(rule_id or '').split('.') if p]
    slug = (parts[-1] if parts else '').replace('-', ' ').replace('_', ' ').strip().title()
    for acronym in sast_common._ACRONYMS:
        slug = re.sub(rf"\b{acronym}\b", acronym.upper(), slug, flags=re.IGNORECASE)

    if cwe_name:
        name = cwe_name
    elif 3 <= len(slug) <= 50:
        name = slug
    elif fallback:
        name = re.split(r"(?<=[.!?])\s+", str(fallback).strip())[0][:80]
    else:
        name = str(rule_id or 'Security finding')
    return f"CWE-{cwe_id}: {name}" if cwe_id else name


class RuleTitleTest(unittest.TestCase):
    """`sast_common.rule_title` removed the parentheses of a CWE name with `\\(.*?\\)`, which is quadratic in a label
    with many `(` and no `)`: 100 KB took 23 s. It uses the one-pass function SARIF's title has used since part 1."""

    LABEL_TOKENS = ('CWE-89: ', 'CWE-79:', 'cwe-1:', 'CWE-x: ', ' ', '\n', '(', ')', "('", "')", "('SQL Injection')",
                    'Improper Neutralization', 'x', ')(', '()', '(a)', '(a', 'a)', '89', 'CWE_5')
    FALLBACKS = ('', 'A sentence. Another one.', 'No full stop', 'What? Yes! ok.')
    RULE_IDS = ('', 'rules.sql-injection', 'a.b.xss', 'x', 'rules.' + 'a' * 60, 'rules.csrf_token')

    def test_without_parentheses_gives_the_regexs_result(self):
        from services.parsers.sast_common import without_parentheses
        rng = random.Random(20260930)
        for _ in range(6000):
            text = generated(rng, ('(', ')', 'a', ' ', '\n', "('x')", '()', '\r', ')('))
            with self.subTest(text=text):
                self.assertEqual(without_parentheses(text), re.sub(r"\(.*?\)", "", text))

    def test_sarif_and_the_shared_titles_use_one_function(self):
        from services.parsers import sast_common
        self.assertIs(sarif._without_parentheses, sast_common.without_parentheses)

    def test_rule_title_gives_the_title_it_gave(self):
        from services.parsers.sast_common import rule_title
        rng = random.Random(7)
        for _ in range(8000):
            labels = [generated(rng, self.LABEL_TOKENS, 9) for _ in range(rng.randint(0, 3))]
            rule_id, fallback = rng.choice(self.RULE_IDS), rng.choice(self.FALLBACKS)
            with self.subTest(labels=labels, rule_id=rule_id, fallback=fallback):
                self.assertEqual(rule_title(rule_id, labels, fallback), _old_rule_title(rule_id, labels, fallback))

    def test_the_documented_titles_are_unchanged(self):
        from services.parsers.sast_common import rule_title
        for args, expected in (
                (('rules.x', ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"]),
                 'CWE-89: SQL Injection'),
                (('rules.x', ['CWE-200: Exposure of Sensitive Information (information disclosure) to an Actor']),
                 'CWE-200: Exposure of Sensitive Information  to an Actor'),
                (('python.lang.formatted-sql-query', []), 'Formatted SQL Query'),
                (('a', ['CWE-79'], 'Reflected input. Escape it.'), 'CWE-79: Reflected input.')):
            with self.subTest(args=args):
                self.assertEqual(rule_title(*args), expected)

    def test_a_label_with_many_open_parentheses_takes_linear_time(self):
        from services.parsers.sast_common import rule_title
        for label, text in (('parentheses', '(' * HUNDRED_KB), ('openings before a letter', '(a' * (HUNDRED_KB // 2)),
                            ('quoted openings', "('" * (HUNDRED_KB // 2)),
                            ('openings and a quote', "('a(" * (HUNDRED_KB // 4)),
                            ('openings and a closing one at the end', '(' * HUNDRED_KB + ')')):
            with self.subTest(label=label):
                _title, seconds = timed(rule_title, 'rules.some-rule', ['CWE-89: ' + text], 'fallback')
                self.assertLess(seconds, TIME_LIMIT)

    def test_a_semgrep_report_with_such_a_label_parses_quickly(self):
        doc = _Doc(fx.read_fixture('Semgrep JSON Report', 'findings.json'), 'json')
        raw = doc.with_value(('results', 0, 'extra', 'metadata', 'cwe'), ['CWE-89: ' + '(' * HUNDRED_KB])
        result, seconds = timed(parse, 'Semgrep JSON Report', raw, 'findings.json')
        self.assertEqual(len(result.findings), 4)
        self.assertLess(seconds, 2 * TIME_LIMIT)


if __name__ == '__main__':
    unittest.main()
