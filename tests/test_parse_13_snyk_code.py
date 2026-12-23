"""PARSE-13: Snyk Code (`snyk code test --sarif`), scan type "Snyk Code Scan".

Plan: internal plan PARSE-13. User decision K2 = (a): the severity is the SARIF `level`
(error High, warning Medium, note Low); Snyk's priority score is shown in the description, never used as severity.

What the tests hold, in the order of the plan's list:

- the registry, the catalog row, the hash fields, the coverage category, the recipe;
- the identity: Snyk's own id, not the line (identity, asset id, fingerprint "0", then rule|file|line);
- severity from `level`; the description, the tags, `InTest`;
- completeness: a run that could not parse files (`FAILED_PARSING`) closes nothing (K3);
- another tool's SARIF is refused; the generic SARIF parser reads Snyk Code exactly as it did before;
- Snyk's ignored results go through PARSE-08's path (status, category, expiration; no e-mail is kept, K5);
- the import on PostgreSQL.

The real samples under `tests/fixtures/parsers/Snyk Code Scan/` are recorded in THIRD_PARTY.md.
"""
import copy
import hashlib
import io
import json
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import parser_fixtures as fx
from services.dedup_service import DedupService
from services.parsers import ParseError, _predefined_parsers
from services.parsers.sarif import SARIFParser
from services.parsers.severity_words import collect_unrecognised

KEY = 'Snyk Code Scan'
REAL = {
    'dd-many': 'real-defectdojo-single-project-many-vulns.json',
    'dd-9270': 'real-defectdojo-snykcode-issue-9270.json',
    'cli': 'real-snyk-cli-test-sarif-redacted.json',
    'goof': 'real-snyk-gaf-goof-ignores-redacted.json',
    'empty': 'empty-real-snyk-cli-sast-empty.json',
}
REDACTED = 'REDACTED-BY-SECOPS-PARSE-13'


# ---------------------------------------------------------------------------------------------------------------
# Builders: Snyk's documented output shape (github.com/snyk/code-client-go/sarif), nothing else
# ---------------------------------------------------------------------------------------------------------------

SUPPORTED = [{'isSupported': True, 'lang': 'JavaScript', 'files': 12, 'type': 'SUPPORTED'}]


def _hex(seed):
    return hashlib.sha256(seed.encode()).hexdigest()


def _uuid(seed):
    h = hashlib.sha256(seed.encode()).hexdigest()
    return f'{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}'


def _rule(rule_id, *, short=None, cwe=('CWE-79',), level='warning', categories=('Security',), help_md=None):
    rule = {
        'id': rule_id,
        'name': rule_id.split('/')[-1],
        'shortDescription': {'text': short if short is not None else rule_id},
        'defaultConfiguration': {'level': level},
        'properties': {'tags': ['javascript', 'Security'], 'categories': list(categories),
                       'precision': 'very-high', 'cwe': list(cwe)},
    }
    if help_md is not None:
        rule['help'] = {'markdown': help_md}
    return rule


def _result(rule_id, path, line, *, index=0, level='warning', fingerprints=None, score=500, factors=('fixExamples',),
            steps=1, autofix=False, suppressions=None, message=None, policy=None, columns=(5, 20), **extra):
    region = {'startLine': line, 'endLine': line, 'startColumn': columns[0], 'endColumn': columns[1]}
    result = {
        'ruleId': rule_id,
        'ruleIndex': index,
        'level': level,
        'message': {'text': message if message is not None else f'{rule_id} found in {path}'},
        'locations': [{'physicalLocation': {'artifactLocation': {'uri': path, 'uriBaseId': '%SRCROOT%'},
                                            'region': region}}],
        'fingerprints': dict(fingerprints or {}),
        'codeFlows': [{'threadFlows': [{'locations': [
            {'location': {'id': n, 'physicalLocation': {'artifactLocation': {'uri': path}, 'region': region}}}
            for n in range(steps)]}]}],
        'properties': {'priorityScore': score,
                       'priorityScoreFactors': [{'label': True, 'type': t} for t in factors],
                       'isAutofixable': autofix},
    }
    if policy is not None:
        result['properties']['snykPolicy/v1'] = policy
    if suppressions is not None:
        result['suppressions'] = suppressions
    result.update(extra)
    return result


def _doc(results, rules=None, coverage=SUPPORTED, driver='SnykCode'):
    run = {'tool': {'driver': {'name': driver, 'semanticVersion': '1.0.0', 'version': '1.0.0',
                               'rules': list(rules) if rules is not None else []}},
           'results': list(results)}
    if coverage is not None:
        run['properties'] = {'coverage': copy.deepcopy(coverage)}
    return {'$schema': 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
            'version': '2.1.0', 'runs': [run]}


def _bytes(doc):
    return json.dumps(doc).encode()


def _parse(doc, key=KEY):
    return _predefined_parsers()[key].parse_report(io.BytesIO(_bytes(doc)), 'snyk-code.sarif')


def _real(label, key=KEY):
    return fx.parse_fixture(key, REAL[label])


def _real_doc(label):
    return json.loads(fx.read_fixture(KEY, REAL[label]))


def _ignore(category='wont-fix', *, status=None, expiration='2026-12-31T23:00:00Z', on='2026-09-01T10:00:00.000Z',
            name='Jane Doe', email='jane.doe@example.test', justification='Accepted risk, tracked in SEC-123',
            guid=None, kind='external', state=None):
    entry = {'kind': kind, 'justification': justification,
             'properties': {'category': category, 'expiration': expiration, 'ignoredOn': on,
                            'ignoredBy': {'name': name, 'email': email}}}
    if status is not None:
        entry['status'] = status
    if state is not None:
        entry['state'] = state
    if guid is not None:
        entry['guid'] = guid
    if kind is None:
        del entry['kind']
    return entry


def _severities(findings):
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


# ---------------------------------------------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------------------------------------------

class RegistrationTest(unittest.TestCase):

    def test_the_parser_is_registered_and_is_a_sarif_parser(self):
        from services.parsers.snyk_code import SnykCodeParser
        parser = _predefined_parsers()[KEY]
        self.assertIs(type(parser), SnykCodeParser)
        self.assertIsInstance(parser, SARIFParser)

    def test_the_catalog_row_names_the_snykcode_driver(self):
        from services.scanner_catalog_service import DEFAULT_SCANNERS, SARIF_PARSER_KEYS
        rows = [row for row in DEFAULT_SCANNERS if row[0] == KEY]
        self.assertEqual(rows, [(KEY, KEY, 'sast', (), ('SnykCode',))])
        self.assertIn(KEY, SARIF_PARSER_KEYS)

    def test_identity_is_the_tool_id_alone(self):
        self.assertEqual(DedupService.HASH_FIELDS_PER_SCAN_TYPE[KEY], ['unique_id_from_tool'])

    def test_coverage_category_is_sast(self):
        from services.coverage_service import SCAN_TYPE_CATEGORY
        self.assertEqual(SCAN_TYPE_CATEGORY[KEY], 'SAST')

    def test_a_complete_report_can_close_findings(self):
        from services import scanner_catalog_service as catalog
        tool = SimpleNamespace(parser_definition_id=None, parser_key=KEY)
        self.assertEqual(catalog.closing_capability(tool), catalog.CLOSES)

    def test_the_ci_recipe_runs_snyk_code_with_the_image_snyk_scan_uses(self):
        from services import ci_recipes
        recipe, snyk = ci_recipes.RECIPES[KEY], ci_recipes.RECIPES['Snyk Scan']
        self.assertEqual(recipe.command, 'snyk code test --sarif-file-output={report} {target}')
        self.assertEqual(recipe.image, snyk.image)
        self.assertEqual((recipe.report_file, recipe.findings_exit_codes), ('snyk-code.sarif', (1,)))
        self.assertFalse(recipe.may_write_nothing, 'the CLI writes the SARIF file for a clean run too')
        self.assertIs(ci_recipes.recipe_for('snyk-code-scan'), recipe)
        self.assertNotIn('upload it as SARIF', ' '.join(snyk.notes))
        self.assertIn(KEY, ' '.join(snyk.notes))


# ---------------------------------------------------------------------------------------------------------------
# Identity (K4)
# ---------------------------------------------------------------------------------------------------------------

class IdentityTest(unittest.TestCase):

    def uids(self, doc):
        return {f.file_path: f.unique_id_from_tool for f in _parse(doc).findings}

    def test_the_first_source_a_result_has_is_its_identity(self):
        """`identity` leads (organizer decision, 2026-09-30), then the asset id, then fingerprint "0"."""
        rules = [_rule('javascript/XSS')]
        full = {'0': _hex('a0'), '1': 'aaaa.bbbb', 'identity': _uuid('a-id'),
                'snyk/asset/finding/v1': _uuid('a-asset'), 'snyk/org/project/finding/v1': _uuid('a-project')}
        doc = _doc([
            _result('javascript/XSS', 'a.js', 1, fingerprints=full),
            _result('javascript/XSS', 'b.js', 2, fingerprints={'snyk/asset/finding/v1': _uuid('b-asset'),
                                                               '0': _hex('b0')}),
            _result('javascript/XSS', 'c.js', 3, fingerprints={'snyk/assets/finding/v1': _uuid('c-asset'),
                                                               '0': _hex('c0')}),
            _result('javascript/XSS', 'd.js', 4, fingerprints={'identity': _uuid('d-id'), '0': _hex('d0')}),
            _result('javascript/XSS', 'e.js', 5, fingerprints={'0': _hex('e0'), '1': 'x.y'}),
            _result('javascript/XSS', 'f.js', 6),
        ], rules)
        self.assertEqual(self.uids(doc), {
            'a.js': 'snyk-identity:' + _uuid('a-id'),      # outranks the asset id and "0"
            'b.js': 'snyk-asset:' + _uuid('b-asset'),
            'c.js': 'snyk-asset:' + _uuid('c-asset'),      # Snyk's documentation spells the key "assets"
            'd.js': 'snyk-identity:' + _uuid('d-id'),
            'e.js': 'fp0:' + _hex('e0'),
            'f.js': 'loc:javascript/XSS|f.js|6',
        })

    def test_the_project_scoped_id_is_not_an_identity(self):
        """`snyk/org/project/finding/v1` belongs to one project and branch; a stream takes every branch."""
        doc = _doc([_result('javascript/XSS', 'a.js', 1, fingerprints={
            'snyk/org/project/finding/v1': _uuid('project'), '0': _hex('a0'), '1': 'x.y'})])
        self.assertEqual(self.uids(doc), {'a.js': 'fp0:' + _hex('a0')})

    def test_a_blank_or_malformed_fingerprint_is_passed_over(self):
        doc = _doc([_result('javascript/XSS', 'a.js', 1, fingerprints={
            'snyk/asset/finding/v1': '  ', 'snyk/assets/finding/v1': None, 'identity': 7, '0': _hex('a0')})])
        self.assertEqual(self.uids(doc), {'a.js': 'fp0:' + _hex('a0')})
        for bad in (None, [], 'text', 5, [_hex('a0')]):
            with self.subTest(fingerprints=bad):
                doc = _doc([_result('javascript/XSS', 'a.js', 1)])
                doc['runs'][0]['results'][0]['fingerprints'] = bad
                self.assertEqual(self.uids(doc), {'a.js': 'loc:javascript/XSS|a.js|1'})

    def test_a_moved_line_keeps_the_identity_of_a_fingerprinted_result(self):
        doc = _doc([
            _result('javascript/XSS', 'a.js', 10, fingerprints={'0': _hex('a0')}),
            _result('javascript/Sqli', 'b.js', 20, fingerprints={'identity': _uuid('b')}),
            _result('javascript/PT', 'c.js', 30),
        ])
        moved = copy.deepcopy(doc)
        for result in moved['runs'][0]['results']:
            region = result['locations'][0]['physicalLocation']['region']
            region['startLine'] += 40
            region['endLine'] += 40
        before, after = _parse(doc).findings, _parse(moved).findings
        dedup = DedupService(None)
        fields = DedupService.HASH_FIELDS_PER_SCAN_TYPE[KEY]
        by_path = lambda found: {f.file_path: (f.unique_id_from_tool, dedup.compute_hash(f, KEY, fields=fields),
                                               f.title, f.line) for f in found}
        old, new = by_path(before), by_path(after)
        for path in ('a.js', 'b.js'):
            with self.subTest(path=path):
                self.assertEqual(old[path][:3], new[path][:3], 'same uid, hash and title')
                self.assertEqual(new[path][3], old[path][3] + 40, 'the line column follows the report')
        self.assertNotEqual(old['c.js'][0], new['c.js'][0], 'without a fingerprint the place is the identity')
        self.assertEqual(old['c.js'][0], 'loc:javascript/PT|c.js|30')

    def test_the_hash_reads_the_tool_id_and_nothing_else(self):
        dedup = DedupService(None)
        fields = DedupService.HASH_FIELDS_PER_SCAN_TYPE[KEY]
        a = _parse(_doc([_result('javascript/XSS', 'a.js', 1, level='error', message='one',
                                 fingerprints={'0': _hex('same')})])).findings[0]
        b = _parse(_doc([_result('javascript/Sqli', 'z/b.js', 99, level='note', message='two',
                                 fingerprints={'0': _hex('same')})])).findings[0]
        c = _parse(_doc([_result('javascript/XSS', 'a.js', 1, fingerprints={'0': _hex('other')})])).findings[0]
        self.assertEqual(dedup.compute_hash(a, KEY, fields=fields), dedup.compute_hash(b, KEY, fields=fields))
        self.assertNotEqual(dedup.compute_hash(a, KEY, fields=fields), dedup.compute_hash(c, KEY, fields=fields))

    def test_one_issue_reported_twice_at_one_place_is_one_finding(self):
        """Two matches of a rule on one line carry one fingerprint (the DefectDojo sample has two such pairs)."""
        fingerprint = {'0': _hex('same-line')}
        doc = _doc([_result('javascript/XSS', 'a.js', 13, fingerprints=fingerprint, columns=(26, 32)),
                    _result('javascript/XSS', 'a.js', 13, fingerprints=fingerprint, columns=(63, 72))])
        found = _parse(doc).findings
        self.assertEqual([f.unique_id_from_tool for f in found], ['fp0:' + _hex('same-line')])

    def test_one_id_shared_by_different_places_does_not_merge_them(self):
        """An id two findings share identifies neither of them, whichever source it came from."""
        for prefix, key in (('snyk-identity', 'identity'), ('snyk-asset', 'snyk/asset/finding/v1'), ('fp0', '0')):
            with self.subTest(source=prefix):
                shared = _uuid('shared')
                doc = _doc([_result('javascript/XSS', 'a.js', 1, fingerprints={key: shared}),
                            _result('javascript/Sqli', 'b.js', 9, fingerprints={key: shared}),
                            _result('javascript/PT', 'c.js', 5, fingerprints={key: _uuid('three')})])
                found = _parse(doc).findings
                uids = {f.file_path: f.unique_id_from_tool for f in found}
                self.assertEqual(len(found), 3)
                self.assertEqual(len(set(uids.values())), 3)
                self.assertTrue(uids['a.js'].startswith(f'{prefix}:{shared}|'))
                self.assertTrue(uids['b.js'].startswith(f'{prefix}:{shared}|'))
                self.assertEqual(uids['c.js'], f'{prefix}:{_uuid("three")}', 'a finding that is unique keeps its id')
                again = {f.file_path: f.unique_id_from_tool for f in _parse(doc).findings}
                self.assertEqual(again, uids, 'the suffix is stable')

    def test_a_shared_asset_id_is_not_in_the_way_when_identity_leads(self):
        """Snyk's own goof data has one asset id on two different findings; both have their own `identity`."""
        shared = {'snyk/asset/finding/v1': _uuid('shared')}
        doc = _doc([_result('javascript/XSS', 'a.js', 1, fingerprints=dict(shared, identity=_uuid('one'))),
                    _result('javascript/Sqli', 'b.js', 9, fingerprints=dict(shared, identity=_uuid('two')))])
        self.assertEqual(self.uids(doc), {'a.js': 'snyk-identity:' + _uuid('one'),
                                          'b.js': 'snyk-identity:' + _uuid('two')})

    def test_a_uid_never_outgrows_the_column(self):
        """n_finding.unique_id_from_tool is String(500)."""
        doc = _doc([_result('javascript/XSS', 'p/' * 400 + 'a.js', 1),
                    _result('javascript/XSS', 'b.js', 2, fingerprints={'identity': 'x' * 900})])
        found = _parse(doc).findings
        self.assertEqual(len(found), 2)
        for f in found:
            with self.subTest(uid=f.unique_id_from_tool[:30]):
                self.assertLessEqual(len(f.unique_id_from_tool), 500)
        self.assertEqual(len({f.unique_id_from_tool for f in found}), 2)

    def test_a_result_with_no_place_and_no_fingerprint_is_still_a_finding(self):
        doc = _doc([_result('javascript/XSS', 'a.js', 1), _result('javascript/Sqli', 'b.js', 2)])
        for result in doc['runs'][0]['results']:
            del result['locations']
        found = _parse(doc).findings
        self.assertEqual(len(found), 2)
        self.assertEqual(len({f.unique_id_from_tool for f in found}), 2)
        self.assertTrue(all(f.file_path == '' and f.line is None for f in found))

    def test_the_real_samples_have_distinct_identities(self):
        expected = {'dd-many': (204, {'fp0'}), 'dd-9270': (38, {'fp0'}), 'cli': (11, {'snyk-identity'}),
                    'goof': (11, {'snyk-identity'})}
        for label, (count, kinds) in expected.items():
            with self.subTest(sample=label):
                found = _real(label).findings
                uids = [f.unique_id_from_tool for f in found]
                self.assertEqual((len(uids), len(set(uids))), (count, count))
                self.assertEqual({u.split(':')[0] for u in uids}, kinds)

    def test_the_defectdojo_samples_keep_their_206_and_39_results_as_204_and_38_findings(self):
        self.assertEqual(len(_real_doc('dd-many')['runs'][0]['results']), 206)
        self.assertEqual(len(_real_doc('dd-9270')['runs'][0]['results']), 39)
        self.assertEqual(len(_real('dd-many').findings), 204)
        self.assertEqual(len(_real('dd-9270').findings), 38)

    def test_the_same_report_in_another_order_gives_the_same_findings(self):
        for label in ('dd-9270', 'cli', 'goof'):
            with self.subTest(sample=label):
                doc = _real_doc(label)
                flipped = copy.deepcopy(doc)
                flipped['runs'][0]['results'].reverse()
                rows = lambda d: sorted((f.unique_id_from_tool, f.severity, f.title, f.file_path, f.line,
                                         (f.suppression or {}).get('state')) for f in _parse(d).findings)
                self.assertEqual(rows(doc), rows(flipped))


# ---------------------------------------------------------------------------------------------------------------
# Severity (K2 = a), description, tags
# ---------------------------------------------------------------------------------------------------------------

class SeverityTest(unittest.TestCase):

    def severity_of(self, **kw):
        found = _parse(_doc([_result('javascript/XSS', 'a.js', 1, **kw)], [_rule('javascript/XSS')])).findings
        return found[0].severity

    def test_the_sarif_level_is_the_severity(self):
        for level, severity in (('error', 'High'), ('warning', 'Medium'), ('note', 'Low'), ('none', 'Info')):
            with self.subTest(level=level):
                self.assertEqual(self.severity_of(level=level), severity)

    def test_the_priority_score_never_changes_it(self):
        for score in (0, 301, 399, 400, 699, 700, 899, 900, 1000):
            with self.subTest(score=score):
                self.assertEqual(self.severity_of(level='note', score=score), 'Low')
                self.assertEqual(self.severity_of(level='error', score=score), 'High')

    def test_a_missing_level_takes_the_rules_then_the_sarif_default(self):
        doc = _doc([_result('javascript/XSS', 'a.js', 1), _result('javascript/Sqli', 'b.js', 2)],
                   [_rule('javascript/XSS', level='error'), _rule('javascript/Sqli', level='note')])
        for result in doc['runs'][0]['results']:
            del result['level']
        found = {f.file_path: f.severity for f in _parse(doc).findings}
        self.assertEqual(found, {'a.js': 'High', 'b.js': 'Low'})
        del doc['runs'][0]['tool']['driver']['rules']
        self.assertEqual({f.severity for f in _parse(doc).findings}, {'Medium'}, 'SARIF 3.27.10: warning')

    def test_a_word_no_table_knows_is_counted_and_passed_over(self):
        doc = _doc([_result('javascript/XSS', 'a.js', 1, level='critical')], [_rule('javascript/XSS', level='note')])
        with collect_unrecognised() as unrecognised:
            found = _parse(doc).findings
        self.assertEqual(found[0].severity, 'Low', "the rule's own level, as for a missing one")
        self.assertEqual(unrecognised.words['critical'], 1)

    def test_the_real_samples_follow_the_level(self):
        expected = {'dd-many': {'High': 13, 'Medium': 17, 'Low': 174},
                    'dd-9270': {'High': 12, 'Medium': 23, 'Low': 3},
                    'cli': {'High': 4, 'Medium': 7},
                    'goof': {'High': 4, 'Medium': 7}}
        for label, counts in expected.items():
            with self.subTest(sample=label):
                self.assertEqual(_severities(_real(label).findings), counts)

    def test_the_priority_score_is_in_the_description(self):
        first = _real('dd-9270').findings[0]
        self.assertEqual((first.severity, first.file_path, first.line), ('Medium', 'frontend/src/app/score-board/'
                                                                                   'score-board.component.ts', 216))
        self.assertIn('Priority score 504 (multipleOccurrence, hotFileCodeFlow, fixExamples)', first.description)


class FieldsTest(unittest.TestCase):

    def first(self, result=None, rule=None, **kw):
        rule = rule or _rule('javascript/XSS')
        result = result or _result('javascript/XSS', 'src/a.js', 42, **kw)
        return _parse(_doc([result], [rule])).findings[0]

    def test_title_cwe_path_and_line(self):
        f = self.first()
        self.assertEqual((f.title, f.cwe, f.file_path, f.line), ('CWE-79: javascript/XSS', '79', 'src/a.js', 42))
        f = self.first(rule=_rule('javascript/XSS', short='Cross-site Scripting (XSS)', cwe=('CWE-79', 'CWE-80')))
        self.assertEqual((f.title, f.cwe), ('CWE-79: Cross-site Scripting (XSS)', '79'), 'the first CWE')

    def test_the_title_has_no_location_so_a_moved_line_does_not_rename_the_finding(self):
        rule = _rule('javascript/XSS', short='Cross-site Scripting (XSS)')
        a = self.first(rule=rule)
        b = _parse(_doc([_result('javascript/XSS', 'src/a.js', 400)], [rule])).findings[0]
        self.assertEqual(a.title, b.title)
        self.assertNotIn('src/a.js', a.title)

    def test_a_long_short_description_is_kept_whole(self):
        """The generic SARIF parser fell back to a slug for one over 50 characters."""
        name = 'Allocation of Resources Without Limits or Throttling'
        f = self.first(rule=_rule('javascript/NoRate', short=name, cwe=('CWE-770',)),
                       result=_result('javascript/NoRate', 'a.js', 1))
        self.assertEqual(f.title, f'CWE-770: {name}')

    def test_no_cwe_or_no_rule_still_gives_a_title(self):
        f = self.first(rule=_rule('javascript/XSS', cwe=()))
        self.assertEqual((f.title, f.cwe), ('javascript/XSS', ''))
        f = _parse(_doc([_result('javascript/Unknown', 'a.js', 1, message='Something is wrong. More.')])).findings[0]
        self.assertEqual((f.title, f.cwe), ('Unknown', ''))

    def test_a_rule_is_found_by_its_index_when_the_id_is_unknown(self):
        result = _result('javascript/Renamed', 'a.js', 1, index=1)
        f = _parse(_doc([result], [_rule('javascript/XSS'), _rule('javascript/Sqli', short='SQL Injection',
                                                                  cwe=('CWE-89',))])).findings[0]
        self.assertEqual((f.title, f.cwe), ('CWE-89: SQL Injection', '89'))

    def test_tags(self):
        self.assertEqual(self.first().tags, ['snyk-code', 'sast'])
        test_rule = _rule('javascript/HardcodedSecret/test', categories=('Security', 'InTest'))
        f = self.first(rule=test_rule, result=_result('javascript/HardcodedSecret/test', 'test/a.spec.js', 7))
        self.assertEqual(f.tags, ['snyk-code', 'sast', 'snyk-code:in-test'])

    def test_in_test_follows_the_rules_category_on_the_real_samples(self):
        """Independent of the parser: the oracle reads the raw report with the plan's identity order."""
        for label, expected in (('dd-many', 168), ('dd-9270', 3)):
            with self.subTest(sample=label):
                doc = _real_doc(label)
                in_test = {r['id'] for r in doc['runs'][0]['tool']['driver']['rules']
                           if 'InTest' in r['properties']['categories']}
                oracle = {'fp0:' + r['fingerprints']['0'] for r in doc['runs'][0]['results']
                          if r['ruleId'] in in_test}
                tagged = {f.unique_id_from_tool for f in _real(label).findings if 'snyk-code:in-test' in f.tags}
                self.assertEqual(tagged, oracle)
                self.assertEqual(len(tagged), expected)
        for label in ('cli', 'goof'):
            with self.subTest(sample=label):
                self.assertFalse([f for f in _real(label).findings if 'snyk-code:in-test' in f.tags])

    def test_description_facts(self):
        f = self.first(score=803, factors=('hotFileCodeFlow', 'fixExamples'), steps=3, autofix=True,
                       message='Unsanitized input flows into render.')
        self.assertEqual(
            f.description,
            '<p>Unsanitized input flows into render.</p>'
            '<p>Priority score 803 (hotFileCodeFlow, fixExamples). Autofix: available. Data flow: 3 steps.</p>'
            '<p>Rule: <code>javascript/XSS</code></p>')
        f = self.first(score=350, factors=(), steps=1, autofix=False)
        self.assertIn('<p>Priority score 350. Autofix: not available. Data flow: 1 step.</p>', f.description)

    def test_the_policy_severity_is_shown_not_used(self):
        f = self.first(level='warning', policy={'originalLevel': 'warning', 'originalSeverity': 'low',
                                                'severity': 'high'})
        self.assertEqual(f.severity, 'Medium')
        self.assertIn('Snyk severity policy: high (was low)', f.description)

    def test_report_text_is_escaped(self):
        rule = _rule('javascript/<b>XSS', short='<img src=x onerror=alert(1)>')
        result = _result('javascript/<b>XSS', 'a.js', 1, message='<script>alert(1)</script> & more',
                         factors=('<i>x</i>',))
        f = _parse(_doc([result], [rule])).findings[0]
        self.assertNotIn('<script>', f.description)
        self.assertNotIn('<b>XSS', f.description)
        self.assertNotIn('<i>x</i>', f.description)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt; &amp; more', f.description)
        self.assertEqual(f.title, 'CWE-79: <img src=x onerror=alert(1)>', 'a title is data; the page escapes it')

    def test_mitigation_and_references_come_from_the_rules_help(self):
        help_md = ('## Details\nA long explanation.\n\n## Best practices for prevention\n'
                   '* Escape output.\n* Use a CSP.\n\n## References\n'
                   '* [OWASP](https://owasp.org/www-community/attacks/xss/)\n'
                   '* https://cwe.mitre.org/data/definitions/79.html\n* javascript:alert(1)\n')
        f = self.first(rule=_rule('javascript/XSS', help_md=help_md))
        self.assertEqual(f.mitigation, '* Escape output.\n* Use a CSP.')
        self.assertEqual(f.refs, 'https://owasp.org/www-community/attacks/xss/\n'
                                 'https://cwe.mitre.org/data/definitions/79.html')
        bare = self.first(rule=_rule('javascript/XSS', help_md='## Details\nOnly an explanation.\n'))
        self.assertEqual((bare.mitigation, bare.refs), ('', ''))
        self.assertEqual((self.first().mitigation, self.first().refs), ('', ''))

    def test_fields_a_report_does_not_carry_are_left_empty(self):
        f = self.first()
        self.assertEqual((f.cve, f.component_name, f.component_version, f.sast_identity, f.advisory_id),
                         ('', '', '', '', ''))


# ---------------------------------------------------------------------------------------------------------------
# Completeness (K3 = a)
# ---------------------------------------------------------------------------------------------------------------

class CompletenessTest(unittest.TestCase):

    def parse(self, coverage, **kw):
        return _parse(_doc([_result('javascript/XSS', 'a.js', 1, fingerprints={'0': _hex('a')})],
                           [_rule('javascript/XSS')], coverage=coverage), **kw)

    def test_a_clean_run_that_analysed_files_is_complete(self):
        result = _parse(_doc([], coverage=SUPPORTED))
        self.assertEqual((result.format_valid, result.scan_complete, result.findings), (True, True, []))
        self.assertTrue(result.may_close_old)

    def test_files_that_could_not_be_parsed_make_the_run_incomplete(self):
        coverage = SUPPORTED + [
            {'isSupported': False, 'lang': 'TypeScript', 'files': 35, 'type': 'FAILED_PARSING'},
            {'isSupported': False, 'lang': 'XML', 'files': 2, 'type': 'FAILED_PARSING'}]
        result = self.parse(coverage)
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)
        self.assertFalse(result.may_close_old)
        self.assertEqual(len(result.findings), 1, 'the findings are still imported')
        self.assertIn('Snyk Code could not parse 37 file(s) (TypeScript 35, XML 2)', ' '.join(result.diagnostics))
        self.assertEqual(result.coverage['failed_parsing'], {'TypeScript': 35, 'XML': 2})
        self.assertEqual(result.coverage['files_analysed'], 12)

    def test_the_real_samples(self):
        expected = {'dd-many': (None, {'Python': 2, 'JavaScript': 1, 'XML': 2}),
                    'dd-9270': (None, {'TypeScript': 35, 'XML': 2}),
                    'cli': (True, None), 'goof': (True, None), 'empty': (True, None)}
        for label, (complete, failed) in expected.items():
            with self.subTest(sample=label):
                result = _real(label)
                self.assertIs(result.format_valid, True)
                self.assertIs(result.scan_complete, complete)
                self.assertEqual(result.coverage.get('failed_parsing'), failed)

    def test_no_coverage_block_leaves_the_decision_to_sarif(self):
        self.assertIs(self.parse(None).scan_complete, True)

    def test_a_coverage_that_lists_no_analysed_file_is_not_a_clean_scan(self):
        for coverage in ([], [{'isSupported': True, 'lang': 'Go', 'files': 0, 'type': 'SUPPORTED'}]):
            with self.subTest(coverage=coverage):
                result = _parse(_doc([], coverage=coverage))
                self.assertIs(result.format_valid, True)
                self.assertIsNone(result.scan_complete)
                self.assertIn('no analysed file', ' '.join(result.diagnostics))

    def test_an_older_coverage_entry_without_a_type_counts_as_analysed(self):
        result = _parse(_doc([], coverage=[{'isSupported': True, 'lang': 'HTML', 'files': 1}]))
        self.assertIs(result.scan_complete, True)

    def test_a_failed_execution_stays_failed(self):
        doc = _doc([], coverage=SUPPORTED)
        doc['runs'][0]['invocations'] = [{'executionSuccessful': False}]
        result = _parse(doc)
        self.assertIs(result.scan_complete, False)
        self.assertEqual(result.status, 'incomplete')

    def test_a_malformed_coverage_is_ignored_not_a_crash(self):
        for coverage in ('text', 5, {'lang': 'x'}, [None, 'x', 5, {'files': 'many', 'type': 'FAILED_PARSING'},
                                                   {'files': -4, 'lang': 7, 'type': 'FAILED_PARSING'}]):
            with self.subTest(coverage=coverage):
                result = _parse(_doc([_result('javascript/XSS', 'a.js', 1)], coverage=coverage))
                self.assertIs(result.format_valid, True)
                self.assertEqual(len(result.findings), 1)

    def test_a_run_without_results_cannot_tell(self):
        doc = _doc([], coverage=SUPPORTED)
        del doc['runs'][0]['results']
        self.assertIsNone(_parse(doc).scan_complete)


# ---------------------------------------------------------------------------------------------------------------
# Another tool's report, and malformed input
# ---------------------------------------------------------------------------------------------------------------

class RejectionTest(unittest.TestCase):

    def test_another_drivers_sarif_is_not_a_snyk_code_report(self):
        for driver in ('Semgrep OSS', 'CodeQL', 'Snyk Open Source', 'Snyk Container', 'Snyk IaC', 'snyk-cli', ''):
            with self.subTest(driver=driver):
                result = _parse(_doc([], driver=driver))
                self.assertIs(result.format_valid, False)
                self.assertFalse(result.may_close_old)
                self.assertEqual(result.findings, [])
                self.assertTrue(result.diagnostics)

    def test_the_spellings_of_the_driver_name(self):
        for driver in ('SnykCode', 'snykcode', 'Snyk Code', 'snyk-code', 'SnykCode 2'):
            with self.subTest(driver=driver):
                self.assertIs(_parse(_doc([], driver=driver)).format_valid, True)

    def test_one_foreign_run_rejects_the_file(self):
        doc = _doc([_result('javascript/XSS', 'a.js', 1)], [_rule('javascript/XSS')])
        doc['runs'].append(_doc([], driver='Semgrep OSS')['runs'][0])
        result = _parse(doc)
        self.assertIs(result.format_valid, False)
        self.assertIn('run 1', ' '.join(result.diagnostics))
        self.assertIn('Semgrep OSS', ' '.join(result.diagnostics))

    def test_two_snyk_code_runs_are_both_read(self):
        doc = _doc([_result('javascript/XSS', 'a.js', 1, fingerprints={'0': _hex('a')})], [_rule('javascript/XSS')])
        doc['runs'].append(_doc([_result('javascript/Sqli', 'b.js', 2, fingerprints={'0': _hex('b')})],
                                [_rule('javascript/Sqli', cwe=('CWE-89',))])['runs'][0])
        self.assertEqual(sorted(f.file_path for f in _parse(doc).findings), ['a.js', 'b.js'])

    def test_a_clean_report_of_another_sarif_tool_is_never_a_complete_clean_scan(self):
        for key in ('SARIF', 'Semgrep'):
            for name in fx.fixture_files(key):
                if not fx.is_empty_fixture(name):
                    continue
                with self.subTest(fixture=f'{key}/{name}'):
                    result = _predefined_parsers()[KEY].parse_report(fx.open_fixture(key, name), name)
                    self.assertFalse(result.may_close_old and not result.findings)
                    self.assertIs(result.format_valid, False)

    def test_parse_refuses_what_describe_rejects(self):
        parser = _predefined_parsers()[KEY]
        for payload in (b'', b'not json', b'{"runs": "x"}', _bytes(_doc([], driver='CodeQL')), b'[]'):
            with self.subTest(payload=payload[:30]):
                with self.assertRaises(ParseError):
                    parser.parse(io.BytesIO(payload), 'x.sarif')

    def test_snyk_code_output_is_refused_under_snyk_scan(self):
        result = _predefined_parsers()['Snyk Scan'].parse_report(fx.open_fixture(KEY, REAL['cli']), 'x.json')
        self.assertIs(result.format_valid, False)

    def test_malformed_values_never_crash(self):
        """Report text is data: a wrong type is skipped or refused, never a 500."""
        base = _result('javascript/XSS', 'a.js', 1, fingerprints={'0': _hex('a')})
        mutations = {
            'result is a string': lambda doc: doc['runs'][0]['results'].append('x'),
            'result is a list': lambda doc: doc['runs'][0]['results'].append([1]),
            'locations is a string': lambda doc: doc['runs'][0]['results'][0].update(locations='x'),
            'location is a string': lambda doc: doc['runs'][0]['results'][0].update(locations=['x']),
            'region is a list': lambda doc: doc['runs'][0]['results'][0]['locations'][0]['physicalLocation']
            .update(region=[1]),
            'uri is a number': lambda doc: doc['runs'][0]['results'][0]['locations'][0]['physicalLocation']
            ['artifactLocation'].update(uri=5),
            'line is a string': lambda doc: doc['runs'][0]['results'][0]['locations'][0]['physicalLocation']
            ['region'].update(startLine='12'),
            'line is zero': lambda doc: doc['runs'][0]['results'][0]['locations'][0]['physicalLocation']
            ['region'].update(startLine=0),
            'message is a string': lambda doc: doc['runs'][0]['results'][0].update(message='text'),
            'properties is a list': lambda doc: doc['runs'][0]['results'][0].update(properties=[1]),
            'score is a string': lambda doc: doc['runs'][0]['results'][0]['properties'].update(priorityScore='x'),
            'factors is a string': lambda doc: doc['runs'][0]['results'][0]['properties']
            .update(priorityScoreFactors='x'),
            'factors hold numbers': lambda doc: doc['runs'][0]['results'][0]['properties']
            .update(priorityScoreFactors=[1, None, {'type': 5}]),
            'policy is a string': lambda doc: doc['runs'][0]['results'][0]['properties']
            .update(**{'snykPolicy/v1': 'x'}),
            'codeFlows is a string': lambda doc: doc['runs'][0]['results'][0].update(codeFlows='x'),
            'threadFlows is a number': lambda doc: doc['runs'][0]['results'][0].update(codeFlows=[{'threadFlows': 5}]),
            'rules is a string': lambda doc: doc['runs'][0]['tool']['driver'].update(rules='x'),
            'rules hold scalars': lambda doc: doc['runs'][0]['tool']['driver'].update(rules=[1, None, 'x']),
            'rule properties is a list': lambda doc: doc['runs'][0]['tool']['driver']['rules'][0]
            .update(properties=[1]),
            'rule cwe is a number': lambda doc: doc['runs'][0]['tool']['driver']['rules'][0]['properties']
            .update(cwe=79),
            'rule help is a string': lambda doc: doc['runs'][0]['tool']['driver']['rules'][0].update(help='x'),
            'rule markdown is a list': lambda doc: doc['runs'][0]['tool']['driver']['rules'][0]
            .update(help={'markdown': [1]}),
            'rule short is a list': lambda doc: doc['runs'][0]['tool']['driver']['rules'][0]
            .update(shortDescription=['x']),
            'ruleIndex is huge': lambda doc: doc['runs'][0]['results'][0].update(ruleIndex=10 ** 9),
            'ruleIndex is a string': lambda doc: doc['runs'][0]['results'][0].update(ruleIndex='0'),
            'ruleId is a list': lambda doc: doc['runs'][0]['results'][0].update(ruleId=['x']),
            'level is a list': lambda doc: doc['runs'][0]['results'][0].update(level=['error']),
            'suppressions hold scalars': lambda doc: doc['runs'][0]['results'][0].update(suppressions=[1, 'x', None]),
            'suppression properties is a string': lambda doc: doc['runs'][0]['results'][0]
            .update(suppressions=[{'properties': 'x'}]),
            'ignoredBy is a string': lambda doc: doc['runs'][0]['results'][0]
            .update(suppressions=[{'properties': {'ignoredBy': 'Jane'}}]),
            'kind is a number': lambda doc: doc['runs'][0]['results'][0].update(kind=5),
            'coverage entries are scalars': lambda doc: doc['runs'][0]['properties'].update(coverage=[1, 'x']),
        }
        for label, mutate in mutations.items():
            with self.subTest(mutation=label):
                doc = _doc([copy.deepcopy(base)], [_rule('javascript/XSS')])
                mutate(doc)
                result = _parse(doc)
                self.assertIn(result.format_valid, (True, False))
                if result.format_valid:
                    self.assertGreaterEqual(len(result.findings), 0)

    def test_malformed_structure_is_refused_not_a_crash(self):
        """Whatever the generic SARIF checks cannot read is a refusal (422), never an exception (500)."""
        cases = {
            'invocations is a number': ({'invocations': 7}, None),
            'invocations hold strings': ({'invocations': ['x']}, None),
            'notifications is a string': ({'invocations': [{'executionSuccessful': False,
                                                            'toolExecutionNotifications': 'x'}]}, None),
            'notification is a string': ({'invocations': [{'executionSuccessful': False,
                                                           'toolExecutionNotifications': ['x']}]}, None),
            'notification message is a string': ({'invocations': [{'executionSuccessful': False,
                                                                   'toolExecutionNotifications': [
                                                                       {'message': 'x'}]}]}, None),
            'results is a string': ({'results': 'x'}, False),
            'driver name is a number': ({'tool': {'driver': {'name': 5}}}, False),
            'driver name is a list': ({'tool': {'driver': {'name': ['SnykCode']}}}, False),
        }
        for label, (run_update, refused) in cases.items():
            with self.subTest(case=label):
                doc = _doc([])
                doc['runs'][0].update(run_update)
                result = _parse(doc)
                if refused is False:
                    self.assertIs(result.format_valid, False)
                    self.assertFalse(result.may_close_old)
                else:
                    self.assertIn(result.format_valid, (True, False))

    def test_a_document_nested_too_deep_is_refused_not_a_crash(self):
        parser = _predefined_parsers()[KEY]
        payload = b'[' * 100000 + b']' * 100000
        result = parser.parse_report(io.BytesIO(payload), 'deep.json')
        self.assertIs(result.format_valid, False)
        with self.assertRaises(ParseError):
            parser.parse(io.BytesIO(payload), 'deep.json')

    def test_a_huge_report_text_is_bounded(self):
        rule = _rule('javascript/XSS', short='S' * 5000)
        result = _result('javascript/XSS', 'a.js', 1, message='M' * 50000, suppressions=[_ignore(
            justification='J' * 5000, name='N' * 5000, category='C' * 5000)])
        f = _parse(_doc([result], [rule])).findings[0]
        self.assertLessEqual(len(f.title), 510)
        self.assertLessEqual(len(f.suppression['justification']), 1000)
        self.assertLess(len(f.description), 20000)


# ---------------------------------------------------------------------------------------------------------------
# The generic SARIF parser reads a Snyk Code report exactly as before
# ---------------------------------------------------------------------------------------------------------------

#: (finding count, sha256 of the identity rows) of each real sample through the generic SARIF parser, measured on
#: the tree before PARSE-13 (HEAD f19dc15, the parser files unchanged). Rows: tool id, hash, legacy hash,
#: SAST identity, title, CWE, file path, line, severity. `SARIF` and `Semgrep` are one parser and must agree.
GENERIC_SARIF_BEFORE = {
    'dd-many': (204, '98cb7aaaaaebd0068000d75d0c1621519f2ab2f0f7432d6f74d0f77b49aa84ec'),
    'dd-9270': (38, '76b142f78325558b31a4a2a36efecf5194a99c82eb8bc8ada923d48fc1954af0'),
    'cli': (11, '4fbb58a775b1e9baf9b673d95209578dae019a436c5d1f8faa12e6bf04add043'),
    'goof': (11, '4fbb58a775b1e9baf9b673d95209578dae019a436c5d1f8faa12e6bf04add043'),
    'empty': (0, '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945'),
}


class GenericSarifIsUnchangedTest(unittest.TestCase):
    """PARSE-13 adds a parser beside SARIF; it must not move one identity of a plain SARIF import."""

    def rows(self, key, label):
        result = _predefined_parsers()[key].parse_report(fx.open_fixture(KEY, REAL[label]), REAL[label])
        dedup = DedupService(None)
        fields = DedupService.HASH_FIELDS_PER_SCAN_TYPE[key]
        return result, [[f.unique_id_from_tool, dedup.compute_hash(f, key, fields=fields),
                         dedup.compute_legacy_hash(f, key), f.sast_identity, f.title, f.cwe, f.file_path, f.line,
                         f.severity] for f in result.findings]

    def test_identities_of_the_real_snyk_code_samples_under_sarif_and_semgrep(self):
        for key in ('SARIF', 'Semgrep'):
            for label, (count, digest) in GENERIC_SARIF_BEFORE.items():
                with self.subTest(key=key, sample=label):
                    result, rows = self.rows(key, label)
                    self.assertEqual(len(rows), count)
                    self.assertEqual(hashlib.sha256(json.dumps(rows).encode()).hexdigest(), digest)
                    self.assertIs(result.format_valid, True)
                    self.assertIs(result.scan_complete, True, 'the generic reader knows nothing of FAILED_PARSING')

    def test_the_generic_parser_still_keys_a_result_by_rule_file_and_line(self):
        first = self.rows('SARIF', 'dd-9270')[1][0]
        self.assertEqual(first[0], 'javascript/XSS|frontend/src/app/score-board/score-board.component.ts|216')
        self.assertEqual(first[4], 'CWE-79: Cross-site Scripting (XSS) '
                                   '(frontend/src/app/score-board/score-board.component.ts:216)')
        self.assertEqual(DedupService.HASH_FIELDS_PER_SCAN_TYPE['SARIF'],
                         ['unique_id_from_tool', 'title', 'cwe', 'file_path'])

    def test_the_generic_parser_does_not_know_the_snyk_fields(self):
        found = _predefined_parsers()['SARIF'].parse_report(fx.open_fixture(KEY, REAL['goof']), 'x.json').findings
        self.assertTrue(all(f.tags == ['sarif', 'sast'] for f in found))
        self.assertNotIn('Priority score', ' '.join(f.description for f in found))


# ---------------------------------------------------------------------------------------------------------------
# Ignored results: PARSE-08's path (K5: no e-mail is kept)
# ---------------------------------------------------------------------------------------------------------------

class IgnoredResultsTest(unittest.TestCase):

    def one(self, suppressions, **kw):
        return _parse(_doc([_result('javascript/XSS', 'a.js', 1, suppressions=suppressions, **kw)],
                           [_rule('javascript/XSS')])).findings[0]

    def test_the_real_cli_sample_reads_two_ignored_results(self):
        found = {f.unique_id_from_tool: f for f in _real('cli').findings}
        temporary = found['snyk-identity:ef606779-f8c5-4346-97ff-5a9a6d4ef358'].suppression    # NoSqli, index.js:144
        not_vulnerable = found['snyk-identity:c2942d51-e62d-4d15-8ba4-a716e6368604'].suppression   # app.js:31
        for s in (temporary, not_vulnerable):
            self.assertEqual((s['state'], s['kinds'], s['statuses']), ('suppressed', ['external'], ['none']))
        self.assertEqual(
            temporary['justification'],
            f'temporary-ignore, expires 2025-02-11, ignored 2024-10-11 by {REDACTED}: '
            'Experimenting with consistent ignores capability.')
        self.assertEqual(not_vulnerable['justification'], f'not-vulnerable, ignored 2024-10-08 by {REDACTED}')
        self.assertEqual(sum(1 for f in found.values() if f.suppression is None), 9)
        self.assertEqual(len(found), 11)

    def test_the_real_goof_sample_reads_three_accepted_ignores_with_their_guid(self):
        ignored = [f for f in _real('goof').findings if f.suppression]
        self.assertEqual(len(ignored), 3)
        for f in ignored:
            self.assertEqual((f.suppression['state'], f.suppression['kinds'], f.suppression['statuses']),
                             ('suppressed', ['external'], ['accepted']))
            self.assertEqual(f.suppression['guid'], 'bffa1c3c-7d67-4ede-b6d0-7d5208ad041d')
        self.assertEqual(sorted(f.suppression['justification'].split(',')[0] for f in ignored),
                         ['not-vulnerable', 'not-vulnerable', 'temporary-ignore'])

    def test_the_diagnostic_counts_them_first(self):
        result = _real('goof')
        self.assertEqual(result.diagnostics[0],
                         '3 SARIF results carry suppressions (accepted or no status 3, underReview 0, rejected 0)')
        self.assertEqual(result.coverage['suppressions'], {'suppressed': 3})

    def test_status_decides_and_state_is_read_like_status(self):
        for field in ('status', 'state'):
            for word, expected in (('accepted', 'suppressed'), (None, 'suppressed'), ('', 'suppressed'),
                                   ('underReview', 'under_review'), ('rejected', 'rejected'),
                                   ('approved', 'unrecognised')):
                with self.subTest(field=field, word=word):
                    entry = _ignore()
                    if word is not None:
                        entry[field] = word
                    self.assertEqual(self.one([entry]).suppression['state'], expected)

    def test_the_api_response_spelling_of_the_real_sample_reads_the_same(self):
        """Snyk's API answers `state` where the CLI writes `status` (snyk/go-application-framework test data)."""
        doc = _real_doc('goof')
        renamed = copy.deepcopy(doc)
        for result in renamed['runs'][0]['results']:
            for entry in result.get('suppressions') or []:
                entry['state'] = entry.pop('status')
        self.assertEqual([(f.unique_id_from_tool, f.suppression) for f in _parse(renamed).findings],
                         [(f.unique_id_from_tool, f.suppression) for f in _parse(doc).findings])
        for result in renamed['runs'][0]['results']:
            for entry in result.get('suppressions') or []:
                entry['state'] = 'underReview'
        states = {(f.suppression or {}).get('state') for f in _parse(renamed).findings}
        self.assertEqual(states, {None, 'under_review'}, 'an ignore still under review is not an ignore')

    def test_the_categories_and_their_dates_reach_the_reason(self):
        cases = {
            'not-vulnerable': (dict(expiration=None), 'not-vulnerable, ignored 2026-09-01 by Jane Doe: '
                                                      'Accepted risk, tracked in SEC-123'),
            'wont-fix': ({}, 'wont-fix, expires 2026-12-31, ignored 2026-09-01 by Jane Doe: '
                             'Accepted risk, tracked in SEC-123'),
            'temporary-ignore': (dict(justification=''), 'temporary-ignore, expires 2026-12-31, ignored 2026-09-01 '
                                                         'by Jane Doe'),
        }
        for category, (kw, expected) in cases.items():
            with self.subTest(category=category):
                self.assertEqual(self.one([_ignore(category, **kw)]).suppression['justification'], expected)

    def test_a_missing_part_is_left_out(self):
        s = self.one([{'kind': 'external', 'properties': {'category': 'wont-fix'}}]).suppression
        self.assertEqual((s['state'], s['justification']), ('suppressed', 'wont-fix'))
        s = self.one([{'justification': 'Tracked in SEC-1'}]).suppression
        self.assertEqual((s['state'], s['kinds'], s['justification']), ('suppressed', ['external'], 'Tracked in SEC-1'))
        s = self.one([{}]).suppression
        self.assertEqual((s['state'], s['justification']), ('suppressed', ''))

    def test_an_ignore_is_external_unless_the_report_says_otherwise(self):
        self.assertEqual(self.one([_ignore(kind=None)]).suppression['kinds'], ['external'])
        self.assertEqual(self.one([_ignore(kind='inSource')]).suppression['kinds'], ['inSource'])
        self.assertEqual(self.one([_ignore(kind='other')]).suppression['kinds'], ['external'])

    def test_the_ignorers_email_is_never_kept(self):
        """K5: the name may be in the reason; the e-mail is nowhere."""
        email = 'jane.doe@example.test'
        found = _parse(_doc([_result('javascript/XSS', 'a.js', 1, suppressions=[_ignore(email=email)])],
                            [_rule('javascript/XSS')])).findings
        dump = json.dumps([vars(f) for f in found], default=str)
        self.assertNotIn(email, dump)
        self.assertNotIn('example.test', dump)
        self.assertIn('ignored 2026-09-01 by Jane Doe', dump)
        for label in ('cli', 'goof'):
            reasons = ' '.join(f.suppression['justification'] for f in _real(label).findings if f.suppression)
            self.assertNotIn('@', reasons)

    def test_an_ignore_changes_no_identity(self):
        plain = _doc([_result('javascript/XSS', 'a.js', 1, fingerprints={'0': _hex('a')}),
                      _result('javascript/Sqli', 'b.js', 2, fingerprints={'identity': _uuid('b')})])
        ignored = copy.deepcopy(plain)
        ignored['runs'][0]['results'][0]['suppressions'] = [_ignore()]
        ignored['runs'][0]['results'][1]['suppressions'] = [_ignore('not-vulnerable', status='underReview')]
        dedup = DedupService(None)
        fields = DedupService.HASH_FIELDS_PER_SCAN_TYPE[KEY]
        ids = lambda doc: [(f.unique_id_from_tool, dedup.compute_hash(f, KEY, fields=fields), f.title)
                           for f in _parse(doc).findings]
        self.assertEqual(ids(plain), ids(ignored))

    def test_a_merged_identity_is_ignored_only_when_every_row_is(self):
        fingerprint = {'0': _hex('same-line')}
        both = _parse(_doc([_result('javascript/XSS', 'a.js', 13, fingerprints=fingerprint, suppressions=[_ignore()],
                                    columns=(1, 5)),
                            _result('javascript/XSS', 'a.js', 13, fingerprints=fingerprint, suppressions=[_ignore()],
                                    columns=(9, 12))])).findings
        self.assertEqual((len(both), both[0].suppression['state']), (1, 'suppressed'))
        for rows in (([_ignore()], None), (None, [_ignore()]), ([_ignore()], [_ignore(status='rejected')])):
            with self.subTest(rows=rows):
                found = _parse(_doc([_result('javascript/XSS', 'a.js', 13, fingerprints=fingerprint, suppressions=s,
                                             columns=(n, n + 3)) for n, s in zip((1, 9), rows)])).findings
                self.assertEqual(len(found), 1)
                self.assertNotEqual((found[0].suppression or {}).get('state'), 'suppressed')

    def test_a_result_without_suppressions_is_a_normal_result(self):
        for value in (None, [], {}, 'x', 5):
            with self.subTest(value=value):
                self.assertIsNone(self.one(value).suppression)
        doc = _doc([_result('javascript/XSS', 'a.js', 1)], [_rule('javascript/XSS')])
        doc['runs'][0]['results'][0]['suppressions'] = None
        self.assertIsNone(_parse(doc).findings[0].suppression)


# ---------------------------------------------------------------------------------------------------------------
# Classification: the word "snyk" in a scanner's name means Snyk Open Source (SCA) - except here
# ---------------------------------------------------------------------------------------------------------------

class ClassificationTest(unittest.TestCase):

    def classify(self, scanner, path='routes/login.js', tags=('snyk-code', 'sast'), component=''):
        from services.findings_service import FindingsService
        return FindingsService._determine_auto_classification_values(
            test_type=scanner, description='', file_path=path, component_name=component, tags=list(tags))

    def test_snyk_code_findings_are_source_code(self):
        for scanner in ('Snyk Code Scan', 'SnykCode', 'snyk code'):
            with self.subTest(scanner=scanner):
                self.assertEqual(self.classify(scanner), 'sast')
        self.assertEqual(self.classify('Snyk Code Scan', path='config/app.yaml'), 'sast')

    def test_snyk_open_source_is_still_a_package_finding(self):
        self.assertEqual(self.classify('Snyk Scan', path='package.json', tags=('snyk', 'sca'), component='lodash'),
                         'package')
        self.assertEqual(self.classify('Snyk Scan', path='', tags=('snyk', 'sca')), 'package')

    def test_a_cwe_adds_owasp_tags_to_a_snyk_code_finding_like_to_any_sast_finding(self):
        from services.import_service import _cwe_may_imply_owasp
        pf = SimpleNamespace(description='', file_path='routes/login.js', component_name='',
                             tags=['snyk-code', 'sast'])
        self.assertTrue(_cwe_may_imply_owasp(pf, 'Snyk Code Scan'))
        self.assertFalse(_cwe_may_imply_owasp(SimpleNamespace(description='', file_path='package.json',
                                                              component_name='lodash', tags=['snyk']), 'Snyk Scan'))


# ---------------------------------------------------------------------------------------------------------------
# PostgreSQL: the catalog, v3's scanner resolution, the import, the admin page
# ---------------------------------------------------------------------------------------------------------------

from tests import pg_support  # noqa: E402


class _DbCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()


class CatalogTest(_DbCase):

    def test_the_default_row_is_written_with_its_driver(self):
        from models.native import NativeScanTool
        from services import scanner_catalog_service as catalog
        catalog.ensure_defaults(self.db.session)
        self.db.session.commit()
        tool = self.db.session.query(NativeScanTool).filter_by(name=KEY).one()
        self.assertEqual((tool.parser_key, tool.category, tool.sarif_drivers, tool.aliases, tool.is_default,
                          tool.import_enabled), (KEY, 'sast', ['SnykCode'], [], True, True))

    def test_an_existing_row_of_that_name_is_configured_in_place(self):
        from models.native import NativeScanTool
        from services import scanner_catalog_service as catalog
        row = NativeScanTool(name=KEY)
        self.db.session.add(row)
        self.db.session.commit()
        legacy_id = row.id
        catalog.ensure_defaults(self.db.session)
        self.db.session.commit()
        rows = self.db.session.query(NativeScanTool).filter_by(name=KEY).all()
        self.assertEqual([r.id for r in rows], [legacy_id])
        self.assertEqual((rows[0].parser_key, rows[0].sarif_drivers), (KEY, ['SnykCode']))

    def test_the_sarif_driver_resolves_to_the_row(self):
        from services import scanner_catalog_service as catalog
        tool = catalog.resolve_sarif_scanner(self.db.session, ['SnykCode'])
        self.assertEqual(tool.name, KEY)
        self.assertEqual(catalog.resolve_sarif_scanner(self.db.session, ['snykcode', 'Snyk Code']).name, KEY)
        self.assertTrue(catalog.is_sarif_scanner(tool))

    def test_the_other_sarif_drivers_still_resolve_where_they_did(self):
        from services import scanner_catalog_service as catalog
        self.assertEqual(catalog.resolve_sarif_scanner(self.db.session, ['Semgrep OSS']).name, 'Semgrep')
        with self.assertRaises(catalog.UnregisteredSarifDriver):
            catalog.resolve_sarif_scanner(self.db.session, ['CodeQL'])
        with self.assertRaises(catalog.MixedSarifDrivers):
            catalog.resolve_sarif_scanner(self.db.session, ['SnykCode', 'Semgrep OSS'])

    def test_v3_reads_the_scanner_of_a_generic_sarif_upload_from_the_driver(self):
        from services.import_v3_service import V3ImportError, _resolve_scanner
        req = SimpleNamespace(scan_type='SARIF', file=SimpleNamespace(stream=fx.open_fixture(KEY, REAL['cli'])))
        self.assertEqual(_resolve_scanner(self.db.session, req).name, KEY)
        req = SimpleNamespace(scan_type=KEY, file=SimpleNamespace(stream=fx.open_fixture(KEY, REAL['cli'])))
        self.assertEqual(_resolve_scanner(self.db.session, req).name, KEY)
        req = SimpleNamespace(scan_type=KEY, file=SimpleNamespace(stream=fx.open_fixture('Semgrep', 'empty.sarif')))
        with self.assertRaises(V3ImportError) as caught:
            _resolve_scanner(self.db.session, req)
        self.assertEqual(caught.exception.status, 422)
        req = SimpleNamespace(scan_type='Semgrep', file=SimpleNamespace(stream=fx.open_fixture(KEY, REAL['cli'])))
        with self.assertRaises(V3ImportError):
            _resolve_scanner(self.db.session, req)


class ConfigPageTest(_DbCase):

    def test_the_parsers_page_lists_the_scanner(self):
        from models.dashboard import User
        user = User(id='p13-admin', name='p13-admin', email='p13-admin@example.com')
        user.role = 'admin'
        self.db.session.add(user)
        self.db.session.commit()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'p13-admin'
            sess['_fresh'] = True
        html = client.get('/config/parsers').get_data(as_text=True)
        self.assertIn(KEY, html)
        self.assertIn('properties.priorityScore', html, 'its line in the built-in parser table')
        self.assertIn('builtin:' + KEY, html, 'a built-in parser choice for the catalog form')


class ImportTest(_DbCase):
    """`scan_type=Snyk Code Scan` through the real import (v2's name resolution; v3 resolves to the same row)."""

    #: The two ignored results of the real CLI sample, by their `identity` fingerprint.
    TEMPORARY = 'snyk-identity:ef606779-f8c5-4346-97ff-5a9a6d4ef358'      # NoSqli, routes/index.js:144
    NOT_VULNERABLE = 'snyk-identity:c2942d51-e62d-4d15-8ba4-a716e6368604'  # DisablePoweredBy, app.js:31

    def reimport(self, doc, **kwargs):
        from services.import_service import ImportService
        kwargs.setdefault('close_old_findings', True)
        self.build = getattr(self, 'build', 0) + 1
        kwargs.setdefault('build_id', str(self.build))
        raw = doc if isinstance(doc, bytes) else _bytes(doc)
        return ImportService(self.db.session).reimport_scan(
            product_name='app', project_name='app', environment_name='main', scan_type=KEY,
            file_obj=io.BytesIO(raw), filename='snyk-code.sarif', **kwargs)

    def findings(self):
        """{tool id: finding}"""
        from models import NativeFinding
        self.db.session.expire_all()
        return {f.unique_id_from_tool: f for f in self.db.session.query(NativeFinding).all()}

    def fp_bundles(self, finding):
        from services.finding_state_service import live_false_positive_bundles
        return live_false_positive_bundles(self.db.session, finding.id)

    def trace(self, finding):
        from models.native import NativeScannerSuppression
        return self.db.session.get(NativeScannerSuppression, finding.id)

    def simple(self, *rows, coverage=SUPPORTED):
        """A small report; each row is (path, line, fingerprints, extra result keys)."""
        results = [_result('javascript/XSS', path, line, fingerprints=fps, **extra) for path, line, fps, extra in rows]
        return _doc(results, [_rule('javascript/XSS', short='Cross-site Scripting (XSS)')], coverage=coverage)

    def only(self):
        found = self.findings()
        self.assertEqual(len(found), 1)
        return next(iter(found.values()))

    def test_the_cli_sample_imports_with_its_ignores_as_false_positives(self):
        test_import = self.reimport(fx.read_fixture(KEY, REAL['cli']))
        found = self.findings()
        self.assertEqual((test_import.status, test_import.findings_parsed, test_import.findings_new), ('ok', 11, 11))
        self.assertEqual(len(found), 11)
        ignored = {self.TEMPORARY, self.NOT_VULNERABLE}
        self.assertEqual({uid for uid, f in found.items() if f.false_p}, ignored)
        self.assertEqual({uid for uid, f in found.items() if f.active}, set(found) - ignored)
        self.assertIn('2 SARIF results carry suppressions', test_import.diagnostics)

        temporary = found[self.TEMPORARY]
        bundle = self.fp_bundles(temporary)[0]
        self.assertTrue(bundle.name.startswith('Scanner suppression: '))
        self.assertIn('SnykCode external suppression (no status): temporary-ignore, expires 2025-02-11, '
                      f'ignored 2024-10-11 by {REDACTED}: Experimenting with consistent ignores capability.',
                      bundle.justification)
        trace = self.trace(temporary)
        self.assertEqual((trace.state, trace.kinds), ('applied', ['external']))
        self.assertNotIn('@', trace.justification or '')
        self.assertEqual(temporary.hash_code, hashlib.sha256(('v2|' + self.TEMPORARY).encode()).hexdigest())
        self.assertIn('snyk-code', temporary.tags)
        self.assertEqual((temporary.cwe, temporary.file_path, temporary.line), ('943', 'routes/index.js', 144))

    def test_the_same_report_again_changes_nothing(self):
        raw = fx.read_fixture(KEY, REAL['goof'])
        self.reimport(raw)
        first = {uid: f.id for uid, f in self.findings().items()}
        again = self.reimport(raw)
        self.assertEqual({uid: f.id for uid, f in self.findings().items()}, first)
        self.assertEqual((again.findings_new, again.findings_closed, again.findings_reactivated), (0, 0, 0))
        self.assertEqual(len(first), 11, 'the two results that share an asset id are two findings, each by its identity')

    def test_moved_lines_are_the_same_findings(self):
        one, two = {'0': _hex('one')}, {'identity': _uuid('two')}
        self.reimport(self.simple(('a.js', 10, one, {}), ('b.js', 20, two, {})))
        before = {uid: f.id for uid, f in self.findings().items()}
        moved = self.reimport(self.simple(('a.js', 55, one, {}), ('b.js', 65, two, {})))
        found = self.findings()
        self.assertEqual({uid: f.id for uid, f in found.items()}, before, 'no new finding')
        self.assertEqual((moved.findings_new, moved.findings_closed), (0, 0))
        self.assertEqual(sorted((f.file_path, f.line) for f in found.values()), [('a.js', 55), ('b.js', 65)])

    def test_an_ignore_removed_in_snyk_reopens_the_finding(self):
        fps = {'identity': _uuid('x')}
        self.reimport(self.simple(('a.js', 5, fps, {'suppressions': [_ignore()]})))
        self.assertTrue(self.only().false_p)
        self.reimport(self.simple(('a.js', 5, fps, {})))
        finding = self.only()
        self.assertTrue(finding.active)
        self.assertFalse(finding.false_p)
        self.assertEqual(self.trace(finding).state, 'removed')

    def test_an_ignore_under_review_imports_as_an_open_finding_with_a_tag(self):
        self.reimport(self.simple(('a.js', 5, {'identity': _uuid('x')},
                                   {'suppressions': [_ignore(status='underReview')]})))
        finding = self.only()
        self.assertTrue(finding.active)
        self.assertIn('suppression:under-review', finding.tags)

    def test_files_that_failed_to_parse_keep_what_the_run_did_not_show(self):
        a, b = {'identity': _uuid('a')}, {'identity': _uuid('b')}
        self.reimport(self.simple(('a.js', 1, a, {}), ('b.js', 2, b, {})))
        failed = SUPPORTED + [{'isSupported': False, 'lang': 'TypeScript', 'files': 3, 'type': 'FAILED_PARSING'}]
        incomplete = self.reimport(self.simple(('a.js', 1, a, {}), coverage=failed))
        self.assertEqual((incomplete.status, incomplete.findings_closed), ('unknown', 0))
        self.assertTrue(all(f.active and f.mitigated is None for f in self.findings().values()))
        self.assertIn('Snyk Code could not parse 3 file(s) (TypeScript 3)', incomplete.diagnostics)

        complete = self.reimport(self.simple(('a.js', 1, a, {})))
        self.assertEqual((complete.status, complete.findings_closed), ('ok', 1))
        found = self.findings()
        self.assertTrue(found['snyk-identity:' + _uuid('a')].active)
        self.assertIsNotNone(found['snyk-identity:' + _uuid('b')].mitigated)

    def test_another_tools_sarif_is_refused_and_writes_nothing(self):
        from models import NativeFinding
        self.reimport(self.simple(('a.js', 1, {'identity': _uuid('a')}, {})))
        rejected = self.reimport(fx.read_fixture('Semgrep', 'findings.sarif'))
        self.assertEqual((rejected.status, rejected.close_skip_reason), ('format_invalid', 'report_format_invalid'))
        self.assertEqual(self.db.session.query(NativeFinding).count(), 1)
        self.assertTrue(self.only().active)

    def test_a_clean_complete_report_closes_the_stream(self):
        self.reimport(self.simple(('a.js', 1, {'identity': _uuid('a')}, {})))
        clean = self.reimport(fx.read_fixture(KEY, REAL['empty']))
        self.assertEqual((clean.status, clean.findings_closed), ('ok', 1))

    def test_the_same_report_under_generic_sarif_keeps_its_own_identities(self):
        """The plain path: generic uid (rule|file|line), no Snyk fields."""
        from models import NativeFinding
        from services.import_service import ImportService
        ImportService(self.db.session).reimport_scan(
            product_name='app', project_name='app', environment_name='plain', scan_type='SARIF',
            file_obj=fx.open_fixture(KEY, REAL['dd-9270']), filename='snyk.sarif', close_old_findings=True,
            build_id='1')
        uids = {f.unique_id_from_tool for f in self.db.session.query(NativeFinding).all()}
        self.assertIn('javascript/XSS|frontend/src/app/score-board/score-board.component.ts|216', uids)
        self.assertEqual(len(uids), 38)


class V3UploadTest(unittest.TestCase):
    """The HTTP import (`/api/v3/import-scan/`): the scanner read from the file, the scan status, the refusals."""

    TOKEN = 'p13-test-token'
    URL = '/api/v3/import-scan/'

    def setUp(self):
        pg_support.reset_schema()
        os.environ['API_KEY'] = self.TOKEN
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from models.native import NativeProduct
        self.db = db
        db.session.add(NativeProduct(name='contoso'))
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    def post(self, content, scan_type, **overrides):
        data = {'product_name': 'contoso', 'project_name': 'contoso-web', 'environment': 'Tag Release',
                'scan_type': scan_type, 'test_title': 'Snyk Code CI', 'service': 'web',
                'close_old_findings': 'true', 'build_id': '1'}
        data.update(overrides)
        data['file'] = (io.BytesIO(content), 'snyk-code.sarif')
        return self.client.post(self.URL, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {self.TOKEN}'})

    def findings(self):
        from models import NativeFinding
        self.db.session.expire_all()
        return self.db.session.query(NativeFinding).all()

    def test_a_generic_sarif_upload_of_a_snyk_code_report_lands_on_the_snyk_code_scanner(self):
        resp = self.post(fx.read_fixture(KEY, REAL['cli']), 'SARIF')
        self.assertEqual(resp.status_code, 201, resp.get_json())
        body = resp.get_json()
        self.assertEqual((body['scanner'], body['scan_status']), (KEY, 'ok'))
        self.assertEqual(body['statistics']['new'], 11)
        self.assertIn('2 SARIF results carry suppressions', body['diagnostics'])
        found = self.findings()
        self.assertEqual(len(found), 11)
        self.assertEqual(sum(1 for f in found if f.false_p), 2)
        self.assertTrue(all(f.unique_id_from_tool.startswith('snyk-identity:') for f in found))

    def test_the_scanner_name_works_the_same_and_an_incomplete_run_closes_nothing(self):
        first = self.post(fx.read_fixture(KEY, REAL['dd-9270']), KEY)
        self.assertEqual(first.status_code, 201, first.get_json())
        self.assertEqual(first.get_json()['scan_status'], 'unknown')
        self.assertIn('could not parse 37 file(s)', first.get_json()['diagnostics'])
        self.assertEqual(len(self.findings()), 38)
        again = self.post(fx.read_fixture(KEY, 'empty.json'), KEY, build_id='2')
        self.assertEqual(again.status_code, 201, again.get_json())
        self.assertEqual(again.get_json()['scan_status'], 'ok')
        self.assertEqual(again.get_json()['close']['closed'], 38, 'a complete clean run closes the stream')

        incomplete = json.loads(fx.read_fixture(KEY, REAL['dd-9270']))
        incomplete['runs'][0]['results'] = incomplete['runs'][0]['results'][:5]
        third = self.post(_bytes(incomplete), KEY, build_id='3')
        self.assertEqual(third.status_code, 201, third.get_json())
        self.assertEqual(third.get_json()['scan_status'], 'unknown')
        self.assertEqual((third.get_json()['close']['performed'], third.get_json()['close']['closed']), (False, 0))

    def test_another_tools_sarif_is_refused_under_the_snyk_code_name(self):
        resp = self.post(fx.read_fixture('Semgrep', 'findings.sarif'), KEY)
        self.assertEqual(resp.status_code, 422)
        self.assertIn('Semgrep', resp.get_json()['detail'])
        self.assertEqual(self.findings(), [])

    def test_snyk_code_output_is_refused_as_snyk_open_source(self):
        resp = self.post(fx.read_fixture(KEY, REAL['cli']), 'Snyk Scan')
        self.assertEqual(resp.status_code, 422)
        self.assertEqual(self.findings(), [])


if __name__ == '__main__':
    unittest.main()
