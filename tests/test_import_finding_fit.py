"""IMPORT-FINDING-FIT: one parsed value that does not fit the database no longer fails a whole import.

A report can carry `"\\u0000"` (valid JSON; psycopg2 refuses NUL in text and JSONB), a `startLine` past INT4, a title
or path longer than its column, and a confidence that is not a finite number. `services/parsers/storage_fit.py`
makes every finding fit in `ImportService._parse_report`, which v2, v3 and the UI upload all go through.

Each case runs through `_parse_report` and through a real `import_scan` on PostgreSQL. The identity pin says a
finding that already fits comes out unchanged: same `unique_id_from_tool`, same hash code.
"""
import copy
import dataclasses
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from app import create_app  # noqa: E402
from models import db, NativeFinding  # noqa: E402
from services.import_service import ImportService  # noqa: E402
from services.parsers import storage_fit  # noqa: E402
from services.parsers.base import ParsedFinding  # noqa: E402
from tests import pg_support  # noqa: E402

NUL = '\x00'
BIG_LINE = 4294967296


def _trivy(vulns=(), licenses=(), target='package-lock.json'):
    result = {'Target': target}
    if vulns:
        result['Vulnerabilities'] = list(vulns)
    if licenses:
        result['Licenses'] = list(licenses)
    return json.dumps({'SchemaVersion': 2, 'ArtifactName': 'app', 'ArtifactType': 'filesystem',
                       'Results': [result]}).encode()


def _vuln(pkg='lodash', version='4.17.15', vuln_id='CVE-2021-0001', description='Test vulnerability'):
    return {'VulnerabilityID': vuln_id, 'PkgName': pkg, 'InstalledVersion': version, 'Severity': 'HIGH',
            'Description': description}


def _sarif(line, rule='r.rule-one', uri='src/a.py'):
    return json.dumps({'version': '2.1.0', 'runs': [{
        'tool': {'driver': {'name': 'Semgrep', 'rules': [{'id': rule}]}},
        'results': [{'ruleId': rule, 'level': 'error', 'message': {'text': 'something is wrong'},
                     'locations': [{'physicalLocation': {'artifactLocation': {'uri': uri},
                                                         'region': {'startLine': line}}}]}]}]}).encode()


class FitForStorageTestCase(unittest.TestCase):
    """The helper on its own: no database."""

    def finding(self, **values):
        return ParsedFinding(**{'title': 'T', 'severity': 'High', 'description': 'D', **values})

    def test_widths_are_the_models_columns(self):
        from models.native import NativeFinding as Model
        widths = storage_fit._widths()
        for name, width in widths.items():
            self.assertEqual(width, Model.__table__.c[name].type.length, name)
        self.assertEqual(widths['title'], 511)
        self.assertEqual(widths['unique_id_from_tool'], 500)

    def test_nul_is_removed_everywhere_strings_live(self):
        finding = self.finding(
            title=f'a{NUL}b', description=f'd{NUL}e', tags=[f't{NUL}1', 'ok'],
            dast_evidence={f'k{NUL}': [f'v{NUL}', {'x': f'{NUL}y'}]},
            scanner_evidence={'fortify': {'name': f'n{NUL}'}}, cve_record={'refs': [f'{NUL}u']},
            suppression={'justification': f'j{NUL}'})
        kinds = storage_fit.fit_for_storage(finding)
        self.assertEqual(kinds, {storage_fit.NUL})
        self.assertEqual((finding.title, finding.description, finding.tags), ('ab', 'de', ['t1', 'ok']))
        self.assertEqual(finding.dast_evidence, {'k': ['v', {'x': 'y'}]})
        self.assertEqual(finding.scanner_evidence, {'fortify': {'name': 'n'}})
        self.assertEqual(finding.cve_record, {'refs': ['u']})
        self.assertEqual(finding.suppression, {'justification': 'j'})
        self.assertNotIn(NUL, json.dumps(dataclasses.asdict(finding)).replace('\\u0000', NUL))

    def test_lone_surrogate_is_replaced(self):
        finding = self.finding(title='a\ud800b')
        self.assertEqual(storage_fit.fit_for_storage(finding), {storage_fit.SURROGATE})
        self.assertEqual(finding.title, 'a�b')
        finding.title.encode('utf-8')

    def test_line_outside_int4_is_dropped(self):
        for line, expected in ((BIG_LINE, None), (2147483648, None), (-1, None),
                               (2147483647, 2147483647), (0, 0), (42, 42), (None, None)):
            finding = self.finding(line=line)
            storage_fit.fit_for_storage(finding)
            self.assertEqual(finding.line, expected, line)

    def test_text_is_cut_to_the_column_width(self):
        widths = storage_fit._widths()
        values = {name: 'x' * (widths[name] + 50) for name in storage_fit._BOUNDED_TEXT}
        finding = self.finding(**values)
        self.assertEqual(storage_fit.fit_for_storage(finding), {storage_fit.CUT})
        for name in storage_fit._BOUNDED_TEXT:
            self.assertEqual(len(getattr(finding, name)), widths[name], name)

    def test_text_at_the_width_is_left_alone(self):
        finding = self.finding(title='x' * 511, component_name='y' * 200, component_version='z' * 100,
                               cve='c' * 50, cwe='w' * 50, unique_id_from_tool='u' * 500)
        before = copy.deepcopy(finding)
        self.assertEqual(storage_fit.fit_for_storage(finding), set())
        self.assertEqual(finding, before)

    def test_long_id_is_shortened_with_a_stable_hash(self):
        import hashlib
        uid = 'rule|' + 'p/' * 350 + '|7'
        self.assertGreater(len(uid), 500)
        first, again = self.finding(unique_id_from_tool=uid), self.finding(unique_id_from_tool=uid)
        other = self.finding(unique_id_from_tool=uid + '8')
        for item in (first, again, other):
            self.assertEqual(storage_fit.fit_for_storage(item), {storage_fit.ID})
        self.assertEqual(len(first.unique_id_from_tool), 500)
        self.assertEqual(first.unique_id_from_tool, again.unique_id_from_tool)
        self.assertNotEqual(first.unique_id_from_tool, other.unique_id_from_tool)
        self.assertEqual(first.unique_id_from_tool, uid[:480] + '#' + hashlib.sha256(uid.encode()).hexdigest()[:19])

    def test_non_finite_numbers_are_dropped(self):
        finding = self.finding(license_confidence=float('nan'),
                               dast_evidence={'score': float('inf'), 'list': [1.5, float('-inf')]})
        self.assertEqual(storage_fit.fit_for_storage(finding), {storage_fit.NON_FINITE})
        self.assertIsNone(finding.license_confidence)
        self.assertEqual(finding.dast_evidence, {'score': None, 'list': [1.5, None]})
        finding = self.finding(license_confidence=0.9)
        self.assertEqual(storage_fit.fit_for_storage(finding), set())
        self.assertEqual(finding.license_confidence, 0.9)

    def test_a_structure_nested_beyond_reason_is_dropped_not_recursed_into(self):
        value = current = {}
        for _ in range(storage_fit._MAX_DEPTH + 10):
            current['x'] = {}
            current = current['x']
        finding = self.finding(scanner_evidence=value)
        storage_fit.fit_for_storage(finding)
        depth, node = 0, finding.scanner_evidence
        while node:
            node, depth = node['x'], depth + 1
        self.assertLessEqual(depth, storage_fit._MAX_DEPTH)

    def test_the_note_is_count_only_and_absent_when_nothing_changed(self):
        self.assertIsNone(storage_fit.fit_findings([self.finding(), self.finding(line=3)]))
        note = storage_fit.fit_findings([self.finding(title=f'a{NUL}SECRET-TITLE', line=BIG_LINE), self.finding()])
        self.assertIn('1 finding had values changed', note)
        self.assertIn('NUL characters removed: 1', note)
        self.assertIn('line numbers outside the column range dropped: 1', note)
        self.assertNotIn('SECRET-TITLE', note)


class ImportFindingFitTestCase(unittest.TestCase):
    """Through `_parse_report` and a real `import_scan`."""

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    # -- helpers ------------------------------------------------------------------------------------------------
    def parse(self, scan_type, raw):
        return ImportService(db.session)._parse_report(scan_type, io.BytesIO(raw), 'report.json')[0]

    def run_import(self, scan_type, raw, project='fit', environment='dev', reimport=False):
        service = ImportService(db.session)
        method = service.reimport_scan if reimport else service.import_scan
        return method(product_name=project, project_name=project, environment_name=environment,
                      scan_type=scan_type, file_obj=io.BytesIO(raw), filename='report.json')

    def stored(self):
        return db.session.query(NativeFinding).order_by(NativeFinding.id).all()

    def assert_not_failed(self, test_import):
        self.assertEqual(test_import.status, 'ok')

    # -- (a) NUL -------------------------------------------------------------------------------------------------
    def nul_report(self):
        return _trivy([_vuln(pkg=f'lod{NUL}ash', description=f'bad{NUL}text'),
                       _vuln(pkg='express', vuln_id='CVE-2021-0002', description='fine')])

    def test_parse_report_removes_nul_and_keeps_completeness(self):
        clean = self.parse('Trivy Scan', _trivy([_vuln(pkg='lodash', description='badtext'),
                                                _vuln(pkg='express', vuln_id='CVE-2021-0002', description='fine')]))
        result = self.parse('Trivy Scan', self.nul_report())
        self.assertEqual(len(result.findings), 2)
        for finding in result.findings:
            self.assertNotIn(NUL, json.dumps(dataclasses.asdict(finding)).replace('\\u0000', NUL))
        self.assertEqual(result.scan_complete, clean.scan_complete)
        self.assertEqual(result.may_close_old, clean.may_close_old)
        notes = [d for d in result.diagnostics if 'fit storage' in d]
        self.assertEqual(len(notes), 1)
        self.assertIn('NUL characters removed: 1', notes[0])
        self.assertFalse([d for d in clean.diagnostics if 'fit storage' in d])

    def test_import_scan_stores_a_report_with_nul(self):
        self.assert_not_failed(self.run_import('Trivy Scan', self.nul_report()))
        rows = self.stored()
        self.assertEqual(sorted(f.component_name for f in rows), ['express', 'lodash'])
        self.assertIn('badtext', [f.description for f in rows])

    # -- (b) line ------------------------------------------------------------------------------------------------
    def test_parse_report_drops_an_int4_overflowing_line(self):
        result = self.parse('SARIF', _sarif(BIG_LINE))
        self.assertEqual(len(result.findings), 1)
        self.assertIsNone(result.findings[0].line)
        self.assertEqual(self.parse('SARIF', _sarif(2147483647)).findings[0].line, 2147483647)

    def test_import_scan_stores_an_int4_overflowing_line(self):
        self.assert_not_failed(self.run_import('SARIF', _sarif(BIG_LINE)))
        rows = self.stored()
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0].line)

    # -- (c) widths ----------------------------------------------------------------------------------------------
    def long_report(self):
        return _trivy([_vuln(pkg='P' * 700, version='V' * 300, vuln_id='CVE-2021-0001')])

    def test_parse_report_cuts_text_to_the_columns(self):
        finding = self.parse('Trivy Scan', self.long_report()).findings[0]
        self.assertEqual(len(finding.title), 511)
        self.assertEqual(len(finding.component_name), 200)
        self.assertEqual(len(finding.component_version), 100)
        self.assertEqual(len(finding.unique_id_from_tool), 500)

    def test_import_scan_stores_over_width_text(self):
        self.assert_not_failed(self.run_import('Trivy Scan', self.long_report()))
        row = self.stored()[0]
        self.assertEqual((len(row.title), len(row.component_name), len(row.component_version)), (511, 200, 100))

    def test_a_700_character_id_is_stable_and_unique(self):
        import hashlib
        one = _sarif(5, uri='d/' * 330 + 'a.py')
        two = _sarif(5, uri='d/' * 330 + 'b.py')
        ids = []
        for raw in (one, two, one):
            finding = self.parse('SARIF', raw).findings[0]
            ids.append(finding.unique_id_from_tool)
        self.assertEqual({len(i) for i in ids}, {500})
        self.assertEqual(ids[0], ids[2])
        self.assertNotEqual(ids[0], ids[1])
        full = 'r.rule-one|' + 'd/' * 330 + 'a.py|5'
        self.assertGreater(len(full), 500)
        self.assertEqual(ids[0], full[:480] + '#' + hashlib.sha256(full.encode()).hexdigest()[:19])

    def test_a_long_id_reimports_as_the_same_finding(self):
        raw = _sarif(5, uri='d/' * 330 + 'a.py')
        self.assert_not_failed(self.run_import('SARIF', raw))
        first = self.stored()
        self.assertEqual(len(first), 1)
        self.assertEqual(len(first[0].unique_id_from_tool), 500)
        again = self.run_import('SARIF', raw, reimport=True)
        self.assert_not_failed(again)
        rows = self.stored()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].id, first[0].id)
        self.assertEqual(again.findings_new or 0, 0)

    def test_two_long_ids_that_share_a_prefix_stay_two_findings(self):
        raw = _trivy([_vuln(pkg='P' * 700 + 'a'), _vuln(pkg='P' * 700 + 'b', vuln_id='CVE-2021-0002')])
        self.assert_not_failed(self.run_import('Trivy Scan', raw))
        rows = self.stored()
        self.assertEqual(len(rows), 2)
        self.assertEqual(len({r.unique_id_from_tool for r in rows}), 2)

    # -- (d) confidence ------------------------------------------------------------------------------------------
    def licence_report(self):
        base = {'Severity': 'HIGH', 'Category': 'restricted', 'FilePath': 'LICENSE'}
        return _trivy(licenses=[
            {**base, 'Name': 'GPL-3.0', 'PkgName': 'a', 'Confidence': float('nan')},
            {**base, 'Name': 'AGPL-3.0', 'PkgName': 'b', 'Confidence': float('inf')},
            {**base, 'Name': 'MIT', 'PkgName': 'c', 'Confidence': 0.95}])

    def test_parse_report_drops_a_non_finite_confidence(self):
        result = self.parse('Trivy Scan', self.licence_report())
        confidences = sorted((f.component_name, f.license_confidence) for f in result.findings)
        self.assertEqual(confidences, [('a', None), ('b', None), ('c', 0.95)])

    def test_import_scan_stores_a_non_finite_confidence(self):
        self.assert_not_failed(self.run_import('Trivy Scan', self.licence_report()))
        confidences = sorted((f.component_name, f.license_confidence) for f in self.stored())
        self.assertEqual(confidences, [('a', None), ('b', None), ('c', 0.95)])

    # -- identity pin --------------------------------------------------------------------------------------------
    def test_a_finding_that_fits_is_byte_identical(self):
        raw = _trivy([_vuln(), _vuln(pkg='express', vuln_id='CVE-2021-0002')])
        parser = ImportService(db.session)
        from services.parsers import get_parser
        direct = get_parser('Trivy Scan', db.session).parse_report(io.BytesIO(raw), 'report.json')
        through = parser._parse_report('Trivy Scan', io.BytesIO(raw), 'report.json')[0]
        self.assertEqual(through.findings, direct.findings)
        self.assertEqual(through.diagnostics, direct.diagnostics)
        self.run_import('Trivy Scan', raw)
        self.assertEqual(sorted(f.unique_id_from_tool for f in self.stored()),
                         sorted(f.unique_id_from_tool for f in direct.findings))

    def test_no_fixture_report_is_changed(self):
        """Every report under tests/fixtures/parsers parses to findings that already fit: nothing moves."""
        from tests import parser_fixtures as fx
        from tests import parser_identity_lock as lock
        checked = 0
        for folder, keys in sorted(lock.keys_by_folder().items()):
            parser = lock.registry()[keys[0]]
            for filename in fx.fixture_files(folder):
                try:
                    result = parser.parse_report(fx.open_fixture(folder, filename), filename)
                except Exception:  # noqa: BLE001 - a fixture the parser refuses is the lock test's business
                    continue
                if not result.findings:
                    continue
                before = copy.deepcopy(result.findings)
                note = storage_fit.fit_findings(result.findings)
                self.assertIsNone(note, f'{folder}/{filename}: {note}')
                self.assertEqual(result.findings, before, f'{folder}/{filename}')
                checked += 1
        self.assertGreater(checked, 20)


if __name__ == '__main__':
    unittest.main()
