"""PARSE-14 part 1: the in-memory dry run and the two-sample comparison (`services/parser_builder_service.py`).

Counts, per-field coverage, severity mix, unrecognised words, identity uniqueness and collisions, the preview, the
two-run overlap and the volatile-identity block. No database: `DedupService` is built without a session and every
hash is computed with explicit fields.
"""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import parser_builder_service as builder  # noqa: E402
from services import parser_definition_schema as schema  # noqa: E402
from tests.test_parse_14_schema_v2 import fixture, minimal_doc, trivy_doc  # noqa: E402


class DryRunTests(unittest.TestCase):

    def test_counts_coverage_severity_and_identity_of_the_trivy_like_sample(self):
        report = builder.dry_run(trivy_doc(), fixture('trivy-like.json'), 'trivy-like.json')
        self.assertTrue(report.ok)
        self.assertEqual(report.errors, [])
        self.assertEqual(report.total, 5)
        self.assertEqual(report.section_counts, {'vulnerabilities': 3, 'misconfigurations': 2})
        self.assertEqual(report.field_coverage['title'], {'filled': 5, 'total': 5, 'pct': 100})
        self.assertEqual(report.field_coverage['cve'], {'filled': 2, 'total': 5, 'pct': 40})
        self.assertEqual(report.field_coverage['line']['filled'], 2)
        self.assertEqual(report.severity_counts, {'Critical': 1, 'High': 2, 'Medium': 0, 'Low': 1, 'Info': 1})
        self.assertEqual(report.unrecognised_words, {'moderate': 1})
        self.assertEqual(report.uid, {'filled': 5, 'unique': 5, 'collisions': [], 'collided_rows': 0})
        self.assertEqual(report.hash['fields'], ['unique_id_from_tool'])
        self.assertEqual(report.hash['unique'], 5)
        self.assertEqual(report.hash['collisions'], [])
        self.assertEqual(report.hash['stored_findings'], 5)
        self.assertEqual(len(report.preview), 5)
        self.assertEqual(report.preview[0]['severity'], 'Critical')
        self.assertEqual(report.preview[0]['uid'], 'Java|CVE-2024-0001|org.example:lib-a')
        self.assertEqual(report.preview[0]['section'], 'vulnerabilities')
        as_json = json.dumps(report.to_dict())
        self.assertIn('"section_counts"', as_json)

    def test_collisions_are_grouped_and_the_stored_count_says_what_survives(self):
        doc = minimal_doc()
        doc['sections'][0]['fields']['unique_id'] = 'rule'      # the rule alone: two xss rows share it
        doc['dedup_fields'] = ['unique_id_from_tool']
        report = builder.dry_run(doc, fixture('run-a.json'), 'run-a.json')
        self.assertEqual(report.total, 3)
        self.assertEqual(report.uid['unique'], 2)
        self.assertEqual(report.uid['collisions'], [{'value': 'xss', 'count': 2}])
        self.assertEqual(report.uid['collided_rows'], 2)
        self.assertEqual(report.hash['unique'], 2)
        self.assertEqual(report.hash['stored_findings'], 2)
        self.assertEqual(report.hash['collisions'], [{'count': 2, 'rows': [2, 3]}])   # rows are 1-based
        self.assertIn('3 rows', report.summary)
        self.assertIn('2', report.summary)

    def test_hash_fields_without_a_uid_use_the_mapped_fields(self):
        doc = minimal_doc(dedup_fields=['title', 'file_path', 'line'])
        del doc['sections'][0]['fields']['unique_id']
        report = builder.dry_run(doc, fixture('run-a.json'), 'run-a.json')
        self.assertEqual(report.uid['filled'], 0)
        self.assertEqual(report.hash['fields'], ['title', 'file_path', 'line'])
        self.assertEqual(report.hash['unique'], 3)
        # The hash is the import's own: the same bytes DedupService would store, computed with explicit fields.
        from services.dedup_service import DedupService
        from services.parsers.universal_v2 import run_definition
        finding = run_definition(doc, fixture('run-a.json'), 'run-a.json').findings[0]
        expected = DedupService(None).compute_hash(finding, 'custom', fields=['title', 'file_path', 'line'])
        self.assertEqual(report.preview[0]['hash'], expected)

    def test_an_invalid_document_reports_its_problems_and_reads_nothing(self):
        doc = minimal_doc()
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'transforms': [{'op': 'regex'}]}
        report = builder.dry_run(doc, fixture('run-a.json'), 'run-a.json')
        self.assertFalse(report.ok)
        self.assertEqual(report.total, 0)
        self.assertTrue(any('regex' in e for e in report.errors))
        self.assertEqual(report.preview, [])

    def test_an_unreadable_sample_is_an_error_not_an_exception(self):
        report = builder.dry_run(minimal_doc(), b'{broken', 'x.json')
        self.assertFalse(report.ok)
        self.assertTrue(any('JSON' in e for e in report.errors), report.errors)
        report = builder.dry_run(minimal_doc(), b'', 'x.json')
        self.assertFalse(report.ok)

    def test_the_sample_size_is_capped_by_a_code_constant(self):
        big = b'{"issues": [' + b'{"rule":"r","file":"f:1","level":"low","message":"m"},' * 10 + b'{}]}'
        with mock.patch.object(builder, 'PARSER_SAMPLE_MAX_BYTES', 64):
            report = builder.dry_run(minimal_doc(), big, 'x.json')
        self.assertFalse(report.ok)
        self.assertTrue(any('bytes' in e for e in report.errors), report.errors)
        self.assertGreater(builder.PARSER_SAMPLE_MAX_BYTES, 1024 * 1024)

    def test_preview_is_bounded_and_notes_are_carried(self):
        items = [{'rule': f'r{i}', 'file': f'f{i}.py:{i}', 'level': 'low', 'message': ['list']} for i in range(40)]
        content = json.dumps({'issues': items}).encode()
        report = builder.dry_run(minimal_doc(), content, 'many.json')
        self.assertEqual(report.total, 40)
        self.assertEqual(len(report.preview), builder.PREVIEW_ROWS)
        self.assertEqual(report.field_coverage['description']['filled'], 0)
        self.assertIn('description: list value (add first or join)', report.notes)
        self.assertEqual(report.notes['description: list value (add first or join)'], 40)

    def test_nothing_is_written_and_no_session_is_needed(self):
        with mock.patch('services.dedup_service.DedupService.get_hash_fields',
                        side_effect=AssertionError('the dry run must pass explicit fields')):
            report = builder.dry_run(trivy_doc(), fixture('trivy-like.json'), 'trivy-like.json')
        self.assertTrue(report.ok)
        self.assertEqual(report.total, 5)


class CompareRunsTests(unittest.TestCase):

    def test_two_runs_of_a_stable_identity_overlap(self):
        comparison = builder.compare_runs(minimal_doc(), fixture('run-a.json'), fixture('run-b.json'),
                                          'run-a.json', 'run-b.json')
        self.assertEqual(comparison.key, 'uid')
        self.assertEqual(comparison.first_total, 3)
        self.assertEqual(comparison.second_total, 3)
        self.assertEqual(comparison.common, 2)
        self.assertEqual(comparison.only_first, 1)
        self.assertEqual(comparison.only_second, 1)
        self.assertFalse(comparison.volatile)
        self.assertEqual(comparison.first_stored, 3)
        self.assertEqual(comparison.second_stored, 3)
        self.assertIn('2', comparison.summary)
        self.assertIn('stay open', comparison.summary)   # a custom parser never closes the one only the first run has
        as_json = json.dumps(comparison.to_dict())
        self.assertIn('"volatile": false', as_json)

    def test_an_identity_that_never_overlaps_is_volatile(self):
        doc = minimal_doc()
        doc['sections'][0]['fields']['unique_id'] = 'id'            # ISSUE-n: new in every run
        comparison = builder.compare_runs(doc, fixture('run-a.json'), fixture('run-b.json'), 'a.json', 'b.json')
        self.assertEqual(comparison.common, 0)
        self.assertTrue(comparison.volatile)
        self.assertIn('unique_id', comparison.summary)

    def test_without_a_uid_the_hash_is_the_key_and_an_empty_run_is_not_volatile(self):
        doc = minimal_doc(dedup_fields=['title', 'file_path', 'line'])
        del doc['sections'][0]['fields']['unique_id']
        comparison = builder.compare_runs(doc, fixture('run-a.json'), fixture('run-b.json'), 'a.json', 'b.json')
        self.assertEqual(comparison.key, 'hash')
        self.assertEqual(comparison.common, 2)
        comparison = builder.compare_runs(doc, fixture('run-a.json'), b'{"issues": []}', 'a.json', 'empty.json')
        self.assertEqual(comparison.second_total, 0)
        self.assertFalse(comparison.volatile)

    def test_a_volatile_looking_source_key_is_a_warning_before_any_run(self):
        doc = minimal_doc()
        doc['sections'][0]['fields']['unique_id'] = {'concat': ['{ancestor:1:run.id}', '|', '{rule}']}
        self.assertEqual(schema.validate(doc), [])
        warnings = builder.identity_warnings(doc)
        self.assertEqual(len(warnings), 1)
        self.assertIn('run.id', warnings[0])
        doc['sections'][0]['fields']['unique_id'] = {'path': 'fingerprint'}
        self.assertEqual(builder.identity_warnings(doc), [])
        doc['sections'][0]['fields']['unique_id'] = {'path': 'scanTimestamp'}
        self.assertEqual(len(builder.identity_warnings(doc)), 1)

    def test_an_invalid_document_or_sample_yields_an_errored_comparison(self):
        doc = minimal_doc()
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'transforms': [{'op': 'regex'}]}
        comparison = builder.compare_runs(doc, fixture('run-a.json'), fixture('run-b.json'), 'a.json', 'b.json')
        self.assertTrue(comparison.errors)
        self.assertEqual(comparison.common, 0)
        comparison = builder.compare_runs(minimal_doc(), fixture('run-a.json'), b'nope', 'a.json', 'b.json')
        self.assertTrue(comparison.errors)


if __name__ == '__main__':
    unittest.main()
