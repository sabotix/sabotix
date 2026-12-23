"""PARSE-14 part 2, service level: the report structure shown on the Inspect step, the first guess from key names,
the v1 → v2 conversion, the coded parser request, the AI step state (K2 b, K3 b, K4 a) and the unbounded preview.

No database. Fixtures are the synthetic reports of part 1 (`tests/fixtures/parser_builder/`).
"""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import parser_builder_service as builder  # noqa: E402
from services import parser_definition_schema as schema  # noqa: E402
from services.parsers import ParseError  # noqa: E402
from tests.test_parse_14_schema_v2 import fixture, minimal_doc  # noqa: E402


class DetectFormatTests(unittest.TestCase):

    def test_the_format_comes_from_the_content_then_the_name(self):
        self.assertEqual(builder.detect_format('x.json', fixture('run-a.json')), 'json')
        self.assertEqual(builder.detect_format('report.txt', fixture('run-a.json')), 'json')
        self.assertEqual(builder.detect_format('r.xml', fixture('report.xml')), 'xml')
        self.assertEqual(builder.detect_format('r.csv', fixture('report.csv')), 'csv')
        self.assertEqual(builder.detect_format('r.txt', fixture('report.csv')), 'csv')

    def test_an_archive_or_binary_is_unsupported(self):
        self.assertIsNone(builder.detect_format('scan.acz', b'PK\x03\x04' + b'\x00' * 40))
        self.assertIsNone(builder.detect_format('scan.fpr', b'PK\x03\x04' + b'\x00' * 40))
        self.assertIsNone(builder.detect_format('scan.bin', bytes(range(256))))
        self.assertIsNone(builder.detect_format('empty.json', b''))


class StructureTests(unittest.TestCase):

    def test_json_structure_lists_keys_types_and_counts_without_values(self):
        shape = builder.structure(fixture('trivy-like.json'), 'json', 'trivy-like.json')
        text = '\n'.join(shape.lines)
        self.assertIn('"Results": [object ×2]', text)
        self.assertIn('"Vulnerabilities": [object ×3]', text)
        self.assertIn('"CweIDs": [string', text)
        self.assertIn('"Severity": string', text)
        self.assertIn('"V3Score": number', text)
        # No value of the report is in the structure: neither a title nor an id nor a URL.
        for value in ('Lib A overflow', 'CVE-2024-0001', 'example.invalid', 'org.example:lib-a', '9.8'):
            self.assertNotIn(value, text)
        self.assertEqual(shape.format, 'json')
        self.assertGreaterEqual(shape.depth, 4)
        self.assertGreater(shape.keys, 20)
        self.assertEqual([(a.path, a.count) for a in shape.arrays if a.of_objects][:3],
                         [('$.Results[*]', 2), ('$.Results[*].Vulnerabilities[*]', 3),
                          ('$.Results[*].Misconfigurations[*]', 2)])

    def test_xml_and_csv_structures(self):
        shape = builder.structure(fixture('report.xml'), 'xml', 'report.xml')
        text = '\n'.join(shape.lines)
        self.assertIn('<issue', text)
        self.assertIn('@risk', text)
        self.assertIn('×2', text)
        self.assertNotIn('app.example.invalid', text)
        self.assertNotIn('Missing security header', text)
        shape = builder.structure(fixture('report.csv'), 'csv', 'report.csv')
        self.assertEqual(shape.rows, 3)
        self.assertIn('Vulnerability', '\n'.join(shape.lines))
        self.assertNotIn('Outdated TLS', '\n'.join(shape.lines))

    def test_the_structure_is_bounded(self):
        wide = {'items': [{f'k{i}': i for i in range(400)}]}
        shape = builder.structure(json.dumps(wide).encode(), 'json', 'wide.json')
        self.assertLessEqual(shape.keys_shown, builder.STRUCTURE_MAX_KEYS)
        self.assertTrue(any('more' in line for line in shape.lines))
        deep = {'a': {'b': {'c': {'d': {'e': {'f': {'g': {'h': 1}}}}}}}}
        shape = builder.structure(json.dumps(deep).encode(), 'json', 'deep.json')
        self.assertTrue(any('…' in line for line in shape.lines))

    def test_unreadable_input_is_a_parse_error(self):
        with self.assertRaises(ParseError):
            builder.structure(b'{nope', 'json', 'x.json')


class FirstGuessTests(unittest.TestCase):

    def test_the_guess_for_a_flat_issue_list_is_valid_and_reads_the_sample(self):
        content = fixture('run-a.json')
        doc, notes = builder.first_guess(content, 'json', 'run-a.json')
        self.assertEqual(schema.validate(doc), [], schema.validate(doc))
        section = doc['sections'][0]
        self.assertEqual(section['findings_path'], '$.issues[*]')
        fields = section['fields']
        self.assertEqual(schema.normalize_field(fields['title'])['path'], 'rule')
        self.assertEqual(schema.normalize_field(fields['severity'])['path'], 'level')
        self.assertEqual(schema.normalize_field(fields['description'])['path'], 'message')
        self.assertEqual(schema.normalize_field(fields['unique_id'])['path'], 'id')
        # "src/db.py:12" is a file and a line: the guess splits it.
        self.assertEqual(fields['file_path']['transforms'], [{'op': 'file_line', 'part': 'file'}])
        self.assertEqual(fields['line']['transforms'], [{'op': 'file_line', 'part': 'line'}])
        self.assertEqual(section['severity']['mapping'], {'high': 'High', 'medium': 'Medium'})
        self.assertEqual(doc['dedup_fields'], ['unique_id_from_tool'])
        report = builder.dry_run(doc, content, 'run-a.json')
        self.assertTrue(report.ok)
        self.assertEqual(report.total, 3)
        self.assertEqual(report.preview[0]['line'], 12)

    def test_the_guess_picks_the_array_that_looks_like_findings_and_names_the_others(self):
        content = fixture('trivy-like.json')
        doc, notes = builder.first_guess(content, 'json', 'trivy-like.json')
        self.assertEqual(schema.validate(doc), [], schema.validate(doc))
        section = doc['sections'][0]
        self.assertEqual(section['findings_path'], '$.Results[*].Vulnerabilities[*]')
        fields = section['fields']
        self.assertEqual(schema.normalize_field(fields['title'])['path'], 'Title')
        self.assertEqual(schema.normalize_field(fields['severity'])['path'], 'Severity')
        self.assertEqual(schema.normalize_field(fields['cve'])['path'], 'VulnerabilityID')
        self.assertIn({'op': 'cve_id'}, fields['cve']['transforms'])
        self.assertEqual(fields['cwe']['transforms'], [{'op': 'first'}, {'op': 'cwe_number'}])
        self.assertEqual(schema.normalize_field(fields['component_name'])['path'], 'PkgName')
        self.assertEqual(schema.normalize_field(fields['component_version'])['path'], 'InstalledVersion')
        self.assertEqual(schema.normalize_field(fields['mitigation'])['path'], 'FixedVersion')
        self.assertEqual(fields['file_path'], {'scope': 'ancestor', 'depth': 1, 'path': 'Target'})
        self.assertNotIn('unique_id', fields)                 # VulnerabilityID is an advisory, not an identity
        self.assertEqual(doc['dedup_fields'], ['component_name', 'component_version', 'cve'])
        self.assertTrue(any('$.Results[*].Misconfigurations[*]' in n for n in notes))
        report = builder.dry_run(doc, content, 'trivy-like.json')
        self.assertTrue(report.ok)
        self.assertEqual(report.total, 3)
        self.assertEqual(report.field_coverage['file_path']['filled'], 3)

    def test_the_guess_for_xml_and_csv(self):
        doc, notes = builder.first_guess(fixture('report.xml'), 'xml', 'report.xml')
        self.assertEqual(schema.validate(doc), [], schema.validate(doc))
        section = doc['sections'][0]
        self.assertEqual(section['findings_path'], './/issue')
        self.assertEqual(schema.normalize_field(section['fields']['title'])['path'], 'name')
        self.assertEqual(schema.normalize_field(section['fields']['severity'])['path'], '@risk')
        self.assertEqual(schema.normalize_field(section['fields']['unique_id'])['path'], '@id')
        self.assertEqual(builder.dry_run(doc, fixture('report.xml'), 'report.xml').total, 2)
        doc, notes = builder.first_guess(fixture('report.csv'), 'csv', 'report.csv')
        self.assertEqual(schema.validate(doc), [], schema.validate(doc))
        section = doc['sections'][0]
        self.assertNotIn('findings_path', section)
        self.assertEqual(schema.normalize_field(section['fields']['title'])['path'], 'Vulnerability')
        self.assertEqual(schema.normalize_field(section['fields']['severity'])['path'], 'Risk')
        self.assertEqual(schema.normalize_field(section['fields']['unique_id'])['path'], 'Id')
        self.assertEqual(builder.dry_run(doc, fixture('report.csv'), 'report.csv').total, 3)

    def test_a_report_without_a_findings_array_still_yields_a_valid_skeleton_and_a_note(self):
        doc, notes = builder.first_guess(b'{"scan": {"id": 1}}', 'json', 'x.json')
        self.assertEqual(schema.validate(doc), [], schema.validate(doc))
        self.assertTrue(any('no array' in n.lower() for n in notes))


class V1ToV2Tests(unittest.TestCase):

    def test_a_v1_definition_becomes_a_one_section_document_with_the_same_reading(self):
        import types
        v1 = types.SimpleNamespace(name='legacy', file_format='csv', findings_path=None,
                                   field_mappings={'title': 'Vulnerability', 'severity': 'Risk', 'description': 'Summary',
                                                   'unique_id': 'Id', 'cwe': '', 'line': None},
                                   severity_mapping={'High': 'High', 'Medium': 'Medium', 'Low': 'Low'},
                                   dedup_fields=['unique_id_from_tool'])
        doc = builder.v1_to_v2(v1)
        self.assertEqual(schema.validate(doc), [], schema.validate(doc))
        self.assertEqual(doc['sections'][0]['fields'], {'title': 'Vulnerability', 'severity': 'Risk',
                                                        'description': 'Summary', 'unique_id': 'Id'})
        self.assertEqual(doc['dedup_fields'], ['unique_id_from_tool'])
        report = builder.dry_run(doc, fixture('report.csv'), 'report.csv')
        self.assertEqual([p['title'] for p in report.preview], ['Outdated TLS', 'Weak cipher', 'Old lib'])
        v1.dedup_fields = []
        v1.field_mappings = {'title': 'Vulnerability', 'severity': 'Risk'}
        doc = builder.v1_to_v2(v1)
        self.assertEqual(schema.validate(doc), [], schema.validate(doc))
        self.assertEqual(doc['dedup_fields'], ['title'])          # v1's default hashed severity too; v2 may not


class CodedRequestTests(unittest.TestCase):

    def test_the_package_describes_the_scanner_without_the_sample(self):
        shape = builder.structure(fixture('trivy-like.json'), 'json', 'trivy-like.json')
        report = builder.dry_run(minimal_doc(), fixture('run-a.json'), 'run-a.json')
        markdown, data = builder.coded_request(
            scanner='AcmeScan', version='4.2.1', category='sca', reason='archive',
            notes='audit.json holds the findings; rules.json the titles. <b>bold</b>',
            structure=shape, attempted_doc=minimal_doc(), dry_run_report=report,
            requested_by='admin@example.invalid', filenames=['scan.acz'])
        self.assertIn('# Coded parser request: AcmeScan', markdown)
        self.assertIn('4.2.1', markdown)
        self.assertIn('"Vulnerabilities": [object ×3]', markdown)
        self.assertIn('audit.json holds the findings', markdown)
        self.assertIn('3 rows read', markdown)
        self.assertIn('"schema_version": 2', markdown)
        for value in ('Lib A overflow', 'CVE-2024-0001', 'SQL built from input', 'src/db.py'):
            self.assertNotIn(value, markdown)
        self.assertEqual(data['scanner'], 'AcmeScan')
        self.assertEqual(data['reason'], 'archive')
        self.assertEqual(data['files'], [{'extension': 'acz', 'bytes': None}])   # part 4: never the file name
        self.assertNotIn('preview', data['dry_run'])
        json.dumps(data)


class AiStepStateTests(unittest.TestCase):

    def test_sec_admin_gets_no_card(self):
        self.assertIsNone(builder.ai_step_state('sec_admin', settings=mock.Mock()))
        self.assertIsNone(builder.ai_step_state('po', settings=mock.Mock()))

    def test_admin_sees_the_reason_the_step_is_off(self):
        settings = mock.Mock()
        settings.get.side_effect = lambda key, default=None: {'AI_REVIEW_ENABLED': '0'}.get(key, default)
        state = builder.ai_step_state('admin', settings=settings)
        self.assertFalse(state['available'])
        self.assertEqual(state['reason_key'], 'review_off')
        settings.get.side_effect = lambda key, default=None: {'AI_REVIEW_ENABLED': '1'}.get(key, default)
        with mock.patch('services.ai_review_service.should_trigger_ai_review', return_value=False), \
                mock.patch('services.ai_review_service._licence_allows_ai_review', return_value=True), \
                mock.patch.object(builder, '_cooldown_until', return_value=None):
            state = builder.ai_step_state('admin', settings=settings)
        self.assertEqual(state['reason_key'], 'no_provider')
        with mock.patch('services.ai_review_service.should_trigger_ai_review', return_value=True):
            state = builder.ai_step_state('admin', settings=settings)
        self.assertTrue(state['available'])                   # part 3: the proposal is offered (K2 b)
        self.assertEqual(state['reason_key'], 'ready')
        self.assertIsNone(builder.ai_step_state('admin', settings=None)['available'] or None)


class PreviewTests(unittest.TestCase):

    def test_the_preview_can_be_asked_whole_within_a_cap(self):
        items = [{'rule': f'r{i}', 'file': f'f{i}.py:{i}', 'level': 'low', 'message': 'm'} for i in range(60)]
        content = json.dumps({'issues': items}).encode()
        report = builder.dry_run(minimal_doc(), content, 'many.json')
        self.assertEqual(len(report.preview), builder.PREVIEW_ROWS)
        report = builder.dry_run(minimal_doc(), content, 'many.json', preview_rows=None)
        self.assertEqual(len(report.preview), 60)
        with mock.patch.object(builder, 'PREVIEW_ALL_MAX', 40):
            report = builder.dry_run(minimal_doc(), content, 'many.json', preview_rows=None)
        self.assertEqual(len(report.preview), 40)
        self.assertEqual(report.preview_truncated, 20)


if __name__ == '__main__':
    unittest.main()
