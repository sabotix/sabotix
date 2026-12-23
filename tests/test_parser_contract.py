"""PARSE-01 — the contract every built-in parser keeps.

Board: internal plan, "Parser sözleşmesi". This file checks
the parts of it a machine can check, for EVERY key in `_predefined_parsers()`,
so a parser added later is held to the same rules without anyone remembering to
write the test. Per-parser behaviour (the tool's own field mapping, row-order
independence, its severity table, its empty-report semantics in detail) stays
in that parser's own test file.

Fixture layout and naming: `tests/parser_fixtures.py`.

Only `CatalogAttachesExistingRows` needs the database; everything else is pure.
"""
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import parser_fixtures as fx
from services.parsers import ParseError, _predefined_parsers
from services.parsers.base import BaseScanParser, ParsedFinding

PARSERS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'services', 'parsers')

_CVE = re.compile(r'^CVE-\d{4}-\d{4,}$')
_CWE = re.compile(r'^\d+$')

#: Inputs no parser may read as a report. The import turns a rejection into a
#: 422 (`format_valid=False`: recorded, nothing written, nothing closed) or a 400
#: (`ParseError`/`ValueError` from the parser); anything else is a 500, and a
#: well-formed-looking empty result is worse — it can close every open finding.
MALFORMED_INPUTS = {
    'empty': b'',
    'whitespace': b'  \n\t ',
    'truncated-json-object': b'{"results": [{"id": "x", ',
    'truncated-json-array': b'[{"id": "x", ',
    'truncated-xml': b'<?xml version="1.0"?><report><item severity="high">',
    'json-scalar': b'42',
    'json-null': b'null',
    'json-unrelated-object': b'{"unrelated": true}',
    'json-array-of-scalars': b'[1, 2, 3]',
    'xml-unrelated': b'<?xml version="1.0"?><unrelated/>',
    'plain-text': b'this is not a scan report\n',
    'binary': bytes(range(256)),
}

#: Modules a parser must never import. XML is read through `defusedxml` only
#: (entity expansion, external entities); a parser never reaches the network.
_FORBIDDEN_IMPORTS = re.compile(
    r'^\s*(?:import|from)\s+('
    r'xml(?:\.|\s|$)|lxml\b|requests\b|httpx\b|urllib\.request\b|urllib3\b|'
    r'http\.client\b|socket\b|subprocess\b)',
    re.MULTILINE)
_FORBIDDEN_CALLS = re.compile(r'(?<![\w.])(eval|exec)\s*\(')


#: Contract violations in parsers that predate this test, reported to the
#: organizer rather than fixed in passing. (key, rule) -> why. A listed check is
#: still run: it must keep failing, and the moment it passes the test fails and
#: asks for the entry to be removed, so this list can only shrink.
#: Rules are the names in RULES.
RULES = ('describe_report', 'fixtures', 'malformed', 'foreign_report', 'identity')

#: Empty since PARSE-01 and PARSE-02 fixed every violation the test found (Trivy, Trufflehog,
#: OSV, CycloneDX, Dependency-Check, Snyk), except one fabricated sample.
KNOWN_VIOLATIONS = {
    # PARSE-04, organizer decision D8(a): DefectDojo's real multiple_vulnerabilities_has_multiple_findings.xml is a
    # fabricated sample that gives two dependencies one filePath and one CVE, so they share both the tool identity
    # and the hash. Its two non-CVE advisories on one component (the other half of D8) are separate identities
    # since BUG-06 (0.7.7). Since PARSE-07 its embedded dom4j copies are read as dom4j itself, so adapter-ear1 and
    # adapter-ear2 (one package URL) also hash alike: one library, version and CVE is one finding (PARSE-07, D7).
    ('Dependency Check Scan', 'identity'):
        'the fabricated sample gives two dependencies one filePath and one CVE, hence one identity; since PARSE-07 '
        'its two dom4j copies with one package URL are one finding too (D7)',
}


#: Parser modules that predate `severity_words.py` and map severity their own
#: way. Empty since PARSE-05 migrated the last one (Dependency-Check). Kept so
#: the rule stays visible: nothing is added here; a new exception goes to
#: SEVERITY_EXCEPTIONS with its reason.
LEGACY_SEVERITY_MODULES = frozenset()

#: Parser modules whose tool writes no severity word, so there is none to map:
#: the parser states one rule instead (pip-audit: Medium, as DefectDojo and the
#: OSV fallback; Gitleaks: by rule, Medium for generic-api-key and High for the rest; Trufflehog: Critical when
#: verified, else High). A module that starts reading a severity word must leave this set.
NO_SEVERITY_FIELD_MODULES = frozenset({'services.parsers.pip_audit', 'services.parsers.secrets'})

#: Parser modules that keep their own mapping on purpose, with the reason. Held
#: to it like LEGACY: the moment one routes through severity_words, the test
#: asks for its entry to be removed.
SEVERITY_EXCEPTIONS = {
    'services.parsers.fortify':
        "Fortify Priority Order from impact x likelihood on Fortify's own 0.1-5.0 scale, not CVSS and not a "
        "severity word (user decision 2026-10-04, internal plan); the "
        "InstanceSeverity thresholds only as the fallback when rule metadata is absent (PARSE-05, D4)",
}

_SEVERITY_ROUTE = re.compile(r'\b(SeverityWords|severity_from_cvss)\b')


def _keys():
    return sorted(_predefined_parsers())


def _catalog():
    from services.scanner_catalog_service import DEFAULT_SCANNERS
    return DEFAULT_SCANNERS


def _clean_run_is_empty_output(key):
    """True when this tool's clean-run fixture is empty output (an NDJSON tool that
    prints nothing when it finds nothing). Read from the fixture, so the exemption
    is never broader than the tool's documented behaviour."""
    return any(fx.is_empty_fixture(f) and not fx.read_fixture(key, f).strip()
               for f in fx.fixture_files(key))


def _is_rejected(parser, payload, filename):
    """(rejected, detail). Rejected = ParseError/ValueError, or format_valid False with nothing parsed."""
    import io
    try:
        result = parser.parse_report(io.BytesIO(payload), filename)
    except (ParseError, ValueError) as exc:
        return True, f'raised {type(exc).__name__}'
    except Exception as exc:  # noqa: BLE001 - the point is to name what escaped
        return False, f'raised {type(exc).__name__}: {exc} (the import would answer 500)'
    if result.format_valid is False and not result.findings:
        return True, 'format_valid=False'
    return False, (f'accepted: format_valid={result.format_valid}, scan_complete={result.scan_complete}, '
                   f'{len(result.findings)} findings')


class _KnownViolations:
    """`with self.rule(key, rule):` around a check that KNOWN_VIOLATIONS may excuse."""

    def rule(self, key, rule):
        return _RuleCheck(self, key, rule)


class _RuleCheck:
    def __init__(self, case, key, rule):
        self.case, self.key, self.rule = case, key, rule
        self.known = KNOWN_VIOLATIONS.get((key, rule))

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.known is None:
            return False
        if exc_type is None:
            self.case.fail(f'{self.key!r} now keeps rule {self.rule!r}: remove it from KNOWN_VIOLATIONS')
        # Swallow the expected failure; still let a real error in the test itself surface.
        return issubclass(exc_type, AssertionError)


class RegistrationContract(unittest.TestCase, _KnownViolations):
    """Rule 1 and 2: every parser is in the catalog and the dedup table, consistently."""

    def test_every_key_has_a_catalog_entry_with_a_category(self):
        from services.scanner_catalog_service import CATEGORIES
        parsers = _predefined_parsers()
        for key in _keys():
            if key == fx.GENERIC_SARIF_KEY:
                continue
            with self.subTest(key=key):
                entries = [e for e in _catalog() if key == e[0] or key in e[3]]
                self.assertEqual(len(entries), 1, f'{key!r} must be the name or an alias of exactly one '
                                                  f'DEFAULT_SCANNERS entry')
                name, parser_key, category, _aliases, _drivers = entries[0]
                self.assertIn(category, CATEGORIES)
                self.assertIn(parser_key, parsers)
                self.assertIs(type(parsers[parser_key]), type(parsers[key]),
                              f'{key!r} and its catalog entry {name!r} must use the same parser')

    def test_every_catalog_name_and_alias_is_a_parser_key(self):
        """v2 resolves `scan_type` straight through `get_parser`, so a catalog spelling
        without a parser key imports under v3 and fails under v2."""
        parsers = _predefined_parsers()
        for name, parser_key, _category, aliases, _drivers in _catalog():
            for spelling in (name, parser_key, *aliases):
                with self.subTest(spelling=spelling):
                    self.assertIn(spelling, parsers)

    def test_every_catalog_name_and_alias_has_a_coverage_category(self):
        """An unmapped scanner counts as "Custom" on the coverage matrix."""
        from services.coverage_service import CATEGORIES, SCAN_TYPE_CATEGORY
        for name, _parser_key, _category, aliases, _drivers in _catalog():
            for spelling in (name, *aliases):
                with self.subTest(spelling=spelling):
                    self.assertIn(SCAN_TYPE_CATEGORY.get(spelling), CATEGORIES)

    def test_every_key_has_hash_fields_that_exist_on_a_finding(self):
        from services.dedup_service import DedupService
        known = set(ParsedFinding.__dataclass_fields__)
        for key in _keys():
            with self.subTest(key=key):
                fields = DedupService.HASH_FIELDS_PER_SCAN_TYPE.get(key)
                self.assertTrue(fields, f'{key!r} has no DedupService.HASH_FIELDS_PER_SCAN_TYPE entry')
                self.assertLessEqual(set(fields), known)

    def test_an_alias_group_shares_one_hash_field_list(self):
        """Mapping aliases onto one catalog row must not change any finding's identity."""
        from services.dedup_service import DedupService
        table = DedupService.HASH_FIELDS_PER_SCAN_TYPE
        for name, parser_key, _category, aliases, _drivers in _catalog():
            with self.subTest(scanner=name):
                lists = {spelling: table.get(spelling) for spelling in (name, parser_key, *aliases)}
                self.assertEqual(len({tuple(v or ()) for v in lists.values()}), 1, lists)

    def test_every_parser_states_whether_its_report_is_complete(self):
        """Rule 5: the base `describe_report` answers "don't know", so a parser that
        does not override it can never close a finding."""
        for key, parser in sorted(_predefined_parsers().items()):
            with self.subTest(key=key), self.rule(key, 'describe_report'):
                self.assertIsNot(type(parser).describe_report, BaseScanParser.describe_report)


class KnownViolationsBookkeeping(unittest.TestCase, _KnownViolations):

    def test_every_entry_names_a_parser_and_a_rule(self):
        parsers = _predefined_parsers()
        for key, rule in KNOWN_VIOLATIONS:
            with self.subTest(key=key, rule=rule):
                self.assertIn(key, parsers)
                self.assertIn(rule, RULES)

    def test_a_listed_rule_that_now_passes_fails_the_test(self):
        with mock.patch.dict(KNOWN_VIOLATIONS, {('Example Scan', 'malformed'): 'test entry'}):
            with self.assertRaises(AssertionError) as ctx:
                with _RuleCheck(self, 'Example Scan', 'malformed'):
                    pass
        self.assertIn('remove it from KNOWN_VIOLATIONS', str(ctx.exception))

    def test_a_listed_rule_that_still_fails_is_excused(self):
        with mock.patch.dict(KNOWN_VIOLATIONS, {('Example Scan', 'malformed'): 'test entry'}):
            with _RuleCheck(self, 'Example Scan', 'malformed'):
                self.fail('still broken')

    def test_an_unlisted_rule_is_not_excused(self):
        with self.assertRaises(AssertionError):
            with _RuleCheck(self, 'Example Scan', 'malformed'):
                self.fail('broken')


class SourceContract(unittest.TestCase):
    """Rule 6: no stdlib XML parsing, no network, no eval, in any parser module."""

    def test_parser_modules_import_nothing_forbidden(self):
        for filename in sorted(os.listdir(PARSERS_DIR)):
            if not filename.endswith('.py'):
                continue
            with open(os.path.join(PARSERS_DIR, filename), encoding='utf-8') as fh:
                source = fh.read()
            with self.subTest(module=filename):
                self.assertEqual(_FORBIDDEN_IMPORTS.findall(source), [])
                self.assertEqual(_FORBIDDEN_CALLS.findall(source), [])

    def test_new_parsers_map_severity_through_severity_words(self):
        """Rule 3: one table per scanner, unknown words counted and logged
        (`services/parsers/severity_words.py`)."""
        modules = sorted({type(p).__module__ for p in _predefined_parsers().values()})
        for module in modules:
            path = os.path.join(PARSERS_DIR, module.rsplit('.', 1)[-1] + '.py')
            with open(path, encoding='utf-8') as fh:
                routed = bool(_SEVERITY_ROUTE.search(fh.read()))
            with self.subTest(module=module):
                if module in LEGACY_SEVERITY_MODULES | NO_SEVERITY_FIELD_MODULES | set(SEVERITY_EXCEPTIONS):
                    self.assertFalse(routed, f'{module} uses severity_words now: remove it from '
                                             f'LEGACY_SEVERITY_MODULES / NO_SEVERITY_FIELD_MODULES / '
                                             f'SEVERITY_EXCEPTIONS')
                else:
                    self.assertTrue(routed, f'{module} must map severity through SeverityWords '
                                            f'or severity_from_cvss')

    def test_fixed_severity_modules_are_the_ones_without_a_severity_field(self):
        """PARSE-06 exempts these from "every finding has one severity"; the two lists are one fact."""
        from services.parsers import FIXED_SEVERITY_MODULES
        self.assertEqual(FIXED_SEVERITY_MODULES, NO_SEVERITY_FIELD_MODULES)

    def test_every_legacy_severity_module_is_a_registered_parser(self):
        modules = {type(p).__module__ for p in _predefined_parsers().values()}
        self.assertLessEqual(LEGACY_SEVERITY_MODULES | NO_SEVERITY_FIELD_MODULES | set(SEVERITY_EXCEPTIONS), modules)

    def test_the_severity_sets_do_not_overlap_and_every_exception_gives_a_reason(self):
        sets = (LEGACY_SEVERITY_MODULES, NO_SEVERITY_FIELD_MODULES, set(SEVERITY_EXCEPTIONS))
        self.assertEqual(sum(len(s) for s in sets), len(set().union(*sets)))
        for module, reason in SEVERITY_EXCEPTIONS.items():
            with self.subTest(module=module):
                self.assertTrue(reason.strip())

    def test_the_source_scan_catches_what_it_is_meant_to(self):
        for line in ('import xml.etree.ElementTree as ET', 'from xml.dom import minidom',
                     'import lxml.etree', 'import requests', 'from urllib.request import urlopen',
                     'import socket'):
            with self.subTest(line=line):
                self.assertTrue(_FORBIDDEN_IMPORTS.search(line))
        self.assertTrue(_FORBIDDEN_CALLS.search('x = eval(text)'))
        for line in ('import defusedxml.ElementTree as ET', 'from defusedxml import ElementTree',
                     'from .base import load_json_report'):
            with self.subTest(line=line):
                self.assertFalse(_FORBIDDEN_IMPORTS.search(line))
        self.assertFalse(_FORBIDDEN_CALLS.search('model.eval_score(x); ast.literal_eval(s)'))


class FixtureContract(unittest.TestCase, _KnownViolations):
    """Rules 2–5 and 7 against each parser's own fixtures."""

    def test_every_parser_has_a_findings_fixture_and_a_clean_run_fixture(self):
        for key in _keys():
            with self.subTest(key=key):
                files = fx.fixture_files(key)
                self.assertTrue([f for f in files if not fx.is_empty_fixture(f)],
                                f'no findings fixture in {fx.fixture_dir(key)}')
                self.assertTrue([f for f in files if fx.is_empty_fixture(f)],
                                f'no empty* (clean run) fixture in {fx.fixture_dir(key)}')

    def test_findings_fixtures_produce_well_formed_findings(self):
        for key in _keys():
            for filename in fx.fixture_files(key):
                if fx.is_empty_fixture(filename):
                    continue
                with self.subTest(key=key, fixture=filename), self.rule(key, 'fixtures'):
                    result = fx.parse_fixture(key, filename)
                    self.assertIs(result.format_valid, True, result.diagnostics)
                    self.assertTrue(result.findings, 'a findings fixture produced no findings')
                    for f in result.findings:
                        self.assertIsInstance(f, ParsedFinding)
                        self.assertTrue((f.title or '').strip(), 'empty title')
                        self.assertIn(f.severity, fx.SEVERITIES)
                        self.assertTrue((f.unique_id_from_tool or '').strip(),
                                        f'empty unique_id_from_tool on {f.title!r}')
                        if f.cve:
                            self.assertRegex(f.cve, _CVE, 'cve holds only a CVE id (GHSA etc. do not go here)')
                        if f.cwe:
                            self.assertRegex(str(f.cwe), _CWE, 'cwe is the bare number')
                        if f.line is not None:
                            self.assertIsInstance(f.line, int)
                            self.assertGreaterEqual(f.line, 0)
                        self.assertTrue(all(isinstance(t, str) for t in f.tags))

    def test_identities_are_stable_across_parses(self):
        for key in _keys():
            for filename in fx.fixture_files(key):
                if fx.is_empty_fixture(filename):
                    continue
                with self.subTest(key=key, fixture=filename):
                    first = fx.parse_fixture(key, filename).findings
                    second = fx.parse_fixture(key, filename).findings
                    self.assertEqual(
                        [(f.unique_id_from_tool, f.severity, f.title) for f in first],
                        [(f.unique_id_from_tool, f.severity, f.title) for f in second])

    def test_distinct_findings_in_one_report_never_share_an_identity(self):
        """BUG-06: two different issues must not collapse into one finding. The
        fixtures hold no genuine duplicates, so every finding hashes apart and
        has its own tool identity."""
        from services.dedup_service import DedupService
        dedup = DedupService(None)
        for key in _keys():
            fields = DedupService.HASH_FIELDS_PER_SCAN_TYPE.get(key) or DedupService.DEFAULT_HASH_FIELDS
            collisions = {}
            for filename in fx.fixture_files(key):
                if fx.is_empty_fixture(filename):
                    continue
                findings = fx.parse_fixture(key, filename).findings
                hashes = [dedup.compute_hash(f, key, fields=fields) for f in findings]
                # Import matches on unique_id_from_tool before the hash (PARSE-04:
                # the preview stored 10 of a CycloneDX BOM's 14 findings), so a
                # repeated tool identity merges findings just as a repeated hash does.
                uids = [f.unique_id_from_tool for f in findings]
                collided = [f.unique_id_from_tool for f, h in zip(findings, hashes)
                            if hashes.count(h) > 1 or (f.unique_id_from_tool and uids.count(f.unique_id_from_tool) > 1)]
                if collided:
                    collisions[filename] = collided
            with self.subTest(key=key), self.rule(key, 'identity'):
                self.assertEqual(collisions, {}, f'findings hash to the same identity on {fields}')

    def test_a_clean_run_is_a_valid_report_with_no_findings(self):
        """Rule 5: an empty report is either "finished, nothing found" (complete) or
        "cannot tell" (None). It is never read as a failed run or a foreign format."""
        for key in _keys():
            for filename in fx.fixture_files(key):
                if not fx.is_empty_fixture(filename):
                    continue
                with self.subTest(key=key, fixture=filename), self.rule(key, 'fixtures'):
                    result = fx.parse_fixture(key, filename)
                    self.assertIs(result.format_valid, True, result.diagnostics)
                    self.assertIsNot(result.scan_complete, False, result.diagnostics)
                    self.assertEqual(result.findings, [])


class RejectionContract(unittest.TestCase, _KnownViolations):
    """Rule 6: malformed or foreign input is rejected, never read as a clean scan and never a 500."""

    def test_malformed_input_is_rejected(self):
        for key, parser in sorted(_predefined_parsers().items()):
            accepted = {}
            for label, payload in MALFORMED_INPUTS.items():
                if not payload.strip() and _clean_run_is_empty_output(key):
                    # This tool writes nothing at all on a clean run, so empty
                    # input is its clean run; FixtureContract holds it to that.
                    continue
                rejected, detail = _is_rejected(parser, payload, f'{label}.report')
                if not rejected:
                    accepted[label] = detail
            with self.subTest(key=key), self.rule(key, 'malformed'):
                self.assertEqual(accepted, {})

    def test_another_scanners_report_never_reads_as_a_clean_complete_scan(self):
        """The failure this guards against: a CI job uploads Trivy output under
        `scan_type=Snyk Scan`, it parses to zero findings, and close-old then
        mitigates every open Snyk finding in the stream. A foreign report may be
        rejected, or read as something, but never as "complete and empty", and
        never a 500.

        Clean reports are fed too, and they are the worse case: another tool's
        clean run parses to zero findings by construction. An empty fixture that
        is literally no output (Trufflehog's) is skipped: nothing is not any
        tool's report, and empty input is the malformed rule's business."""
        parsers = _predefined_parsers()
        for key, parser in sorted(parsers.items()):
            wrong = {}
            for other in _keys():
                # A parser reads its own family's reports: the same class, or a subclass of it. SARIF is
                # self-identifying, so the generic SARIF parser rightly reads a Snyk Code report (PARSE-13); the
                # other direction is not skipped: a generic SARIF report must never be Snyk Code's clean scan.
                if isinstance(parsers[other], type(parser)):
                    continue
                for filename in fx.fixture_files(other):
                    if fx.is_empty_fixture(filename) and not fx.read_fixture(other, filename).strip():
                        continue
                    try:
                        result = parser.parse_report(fx.open_fixture(other, filename), filename)
                    except (ParseError, ValueError):
                        continue
                    except Exception as exc:  # noqa: BLE001
                        wrong[f'{other}/{filename}'] = f'raised {type(exc).__name__}: {exc} (import answers 500)'
                        continue
                    if result.may_close_old and not result.findings:
                        wrong[f'{other}/{filename}'] = f'read as a complete clean scan: {result.diagnostics}'
            with self.subTest(key=key), self.rule(key, 'foreign_report'):
                self.assertEqual(wrong, {})


class CatalogAttachesExistingRows(unittest.TestCase):
    """Rule 7, last clause: production already holds rows named after DefectDojo's
    scan types ("Checkov Scan", "Anchore Grype", ...) with no parser behind them.
    A new default must configure that row in place, so its id — and every stream
    behind it — stays the same."""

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

    def test_every_default_configures_an_existing_same_named_row_in_place(self):
        from models.native import NativeScanTool
        from services.scanner_catalog_service import ensure_defaults
        legacy_ids = {}
        for name, *_rest in _catalog():
            row = NativeScanTool(name=name)
            self.db.session.add(row)
            self.db.session.flush()
            legacy_ids[name] = row.id
        self.db.session.commit()

        ensure_defaults(self.db.session)
        self.db.session.commit()

        for name, parser_key, category, _aliases, _drivers in _catalog():
            with self.subTest(scanner=name):
                rows = self.db.session.query(NativeScanTool).filter_by(name=name).all()
                self.assertEqual([r.id for r in rows], [legacy_ids[name]])
                self.assertEqual(rows[0].parser_key, parser_key)
                self.assertEqual(rows[0].category, category)
                self.assertTrue(rows[0].import_enabled)


if __name__ == '__main__':
    unittest.main()
