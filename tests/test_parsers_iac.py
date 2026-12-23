"""PARSE-03 — IaC parsers: Checkov (`Checkov Scan`) and KICS (`KICS Scan`).

The shared rules (registration, fixtures, rejection of malformed and foreign
reports) are in tests/test_parser_contract.py. This file holds what is specific
to each tool: its field mapping, identity, severity table and completeness.
Pure Python: no database.
"""
import io
import json
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import parser_fixtures as fx
from services.parsers import ParseError, _predefined_parsers
from services.parsers.base import CLASS_MISCONFIGURATION, CLASS_SECRET, scan_class_from_tags

CHECKOV = 'Checkov Scan'
KICS = 'KICS Scan'


def _parse(key, payload, filename='report.json'):
    if isinstance(payload, (dict, list)):
        payload = json.dumps(payload).encode()
    return _predefined_parsers()[key].parse_report(io.BytesIO(payload), filename)


def _by_uid(findings):
    return {f.unique_id_from_tool: f for f in findings}


def _fixture_json(key, filename):
    return json.loads(fx.read_fixture(key, filename))


def _classify(finding, scan_type):
    from services.findings_service import FindingsService
    return FindingsService._determine_auto_classification_values(
        test_type=scan_type, description=finding.description, file_path=finding.file_path,
        component_name=finding.component_name, tags=finding.tags)


class CheckovMappingTests(unittest.TestCase):
    def setUp(self):
        self.result = fx.parse_fixture(CHECKOV, 'findings.json')
        self.findings = _by_uid(self.result.findings)

    def test_one_finding_per_failed_check(self):
        # Passed checks are not findings. A skipped (source-suppressed) check is one only as a finding that carries
        # its suppression (PARSE-08, part 2; tests/test_parse_08_part2.py): the failed checks are what they were.
        self.assertEqual(sorted(uid for uid, f in self.findings.items() if f.suppression is None), [
            'CKV_AWS_145|/storage/main.tf|aws_s3_bucket.data',
            'CKV_AWS_18|/storage/main.tf|aws_s3_bucket.data',
            'CKV_AWS_18|/storage/main.tf|aws_s3_bucket.logs',
            'CKV_AWS_24|/network/sg.tf|aws_security_group.bastion',
        ])
        self.assertEqual(sorted(uid for uid, f in self.findings.items() if f.suppression is not None),
                         ['CKV_AWS_144|/storage/main.tf|aws_s3_bucket.data'])

    def test_fields(self):
        f = self.findings['CKV_AWS_24|/network/sg.tf|aws_security_group.bastion']
        self.assertEqual(f.title, 'Ensure no security groups allow ingress from 0.0.0.0:0 to port 22')
        self.assertEqual(f.severity, 'Critical')
        self.assertEqual(f.file_path, '/network/sg.tf')
        self.assertEqual(f.line, 3)
        self.assertEqual(f.refs, 'https://docs.example.invalid/policies/networking-1-port-22')
        self.assertIn('CKV_AWS_24', f.description)
        self.assertIn('aws_security_group.bastion', f.description)
        self.assertIn('terraform', f.description)
        self.assertEqual(f.cve, '')
        self.assertEqual(f.cwe, '')
        # The resource is the location, not a component: IaC has no package.
        self.assertEqual(f.component_name, '')

    def test_a_misconfiguration_tagged_for_iac(self):
        for f in self.findings.values():
            self.assertIn('checkov', f.tags)
            self.assertIn('iac', f.tags)
            self.assertEqual(scan_class_from_tags(f.tags), CLASS_MISCONFIGURATION)

    def test_the_machine_specific_absolute_path_is_not_used(self):
        for f in self.findings.values():
            self.assertNotIn('/builds/', f.file_path)
            self.assertNotIn('/builds/', f.unique_id_from_tool)

    def test_a_complete_run_can_close(self):
        self.assertIs(self.result.format_valid, True)
        self.assertIs(self.result.scan_complete, True)
        self.assertTrue(self.result.may_close_old)


class CheckovSeverityTests(unittest.TestCase):
    def test_stated_severities_use_the_table(self):
        findings = _by_uid(fx.parse_fixture(CHECKOV, 'findings.json').findings)
        self.assertEqual(findings['CKV_AWS_145|/storage/main.tf|aws_s3_bucket.data'].severity, 'High')

    def test_no_severity_reads_as_medium_and_is_counted_at_info(self):
        # Open-source Checkov leaves `severity` null; DefectDojo reads that as
        # Medium, and so do we (organizer decision, 2026-09-29).
        with self.assertLogs('services.parsers.checkov', level='INFO') as logs:
            result = fx.parse_fixture(CHECKOV, 'findings.json')
        findings = _by_uid(result.findings)
        self.assertEqual(findings['CKV_AWS_18|/storage/main.tf|aws_s3_bucket.data'].severity, 'Medium')
        self.assertEqual(findings['CKV_AWS_18|/storage/main.tf|aws_s3_bucket.logs'].severity, 'Medium')
        messages = [r.getMessage() for r in logs.records]
        self.assertTrue(any('2 failed checks' in m and 'Medium' in m for m in messages), messages)
        self.assertTrue(all(r.levelname == 'INFO' for r in logs.records if 'failed checks' in r.getMessage()))

    def test_an_unknown_word_reads_as_info_with_a_warning(self):
        doc = _fixture_json(CHECKOV, 'findings.json')
        doc['results']['failed_checks'][1]['severity'] = 'SEVERE'
        with self.assertLogs('services.parsers.severity_words', level='WARNING') as logs:
            result = _parse(CHECKOV, doc)
        f = _by_uid(result.findings)['CKV_AWS_145|/storage/main.tf|aws_s3_bucket.data']
        self.assertEqual(f.severity, 'Info')
        self.assertIn("'severe': 1", logs.records[0].getMessage())

    def test_the_table(self):
        doc = _fixture_json(CHECKOV, 'findings.json')
        check = doc['results']['failed_checks'][1]
        for word, expected in (('CRITICAL', 'Critical'), ('HIGH', 'High'), ('MEDIUM', 'Medium'),
                               ('LOW', 'Low'), ('INFO', 'Info')):
            with self.subTest(word=word):
                check['severity'] = word
                f = _by_uid(_parse(CHECKOV, doc).findings)['CKV_AWS_145|/storage/main.tf|aws_s3_bucket.data']
                self.assertEqual(f.severity, expected)


class CheckovIdentityTests(unittest.TestCase):
    def test_a_list_of_frameworks(self):
        result = fx.parse_fixture(CHECKOV, 'findings_multi_framework.json')
        self.assertIs(result.scan_complete, True)
        self.assertEqual(sorted(_by_uid(result.findings)), [
            'CKV_DOCKER_3|/app/Dockerfile|/app/Dockerfile.',
            'CKV_DOCKER_5|/app/Dockerfile|/app/Dockerfile.RUN|L4',
            'CKV_DOCKER_5|/app/Dockerfile|/app/Dockerfile.RUN|L9',
            'CKV_K8S_20|/deploy/web.yaml|Deployment.default.web',
        ])

    def test_the_same_check_on_two_resources_is_two_findings(self):
        uids = _by_uid(fx.parse_fixture(CHECKOV, 'findings.json').findings)
        self.assertIn('CKV_AWS_18|/storage/main.tf|aws_s3_bucket.data', uids)
        self.assertIn('CKV_AWS_18|/storage/main.tf|aws_s3_bucket.logs', uids)

    def test_moving_a_resource_down_the_file_keeps_its_identity(self):
        doc = _fixture_json(CHECKOV, 'findings.json')
        before = sorted(_by_uid(_parse(CHECKOV, doc).findings))
        for check in doc['results']['failed_checks']:
            check['file_line_range'] = [n + 40 for n in check['file_line_range']]
        self.assertEqual(sorted(_by_uid(_parse(CHECKOV, doc).findings)), before)

    def test_row_order_does_not_change_the_result(self):
        doc = _fixture_json(CHECKOV, 'findings_multi_framework.json')
        forward = {u: (f.severity, f.title, f.line) for u, f in _by_uid(_parse(CHECKOV, doc).findings).items()}
        doc.reverse()
        for report in doc:
            report['results']['failed_checks'].reverse()
        backward = {u: (f.severity, f.title, f.line) for u, f in _by_uid(_parse(CHECKOV, doc).findings).items()}
        self.assertEqual(forward, backward)


class CheckovCompletenessTests(unittest.TestCase):
    def test_a_clean_run_closes(self):
        result = fx.parse_fixture(CHECKOV, 'empty.json')
        self.assertEqual(result.findings, [])
        self.assertIs(result.scan_complete, True)

    def test_a_run_that_evaluated_nothing_cannot_close(self):
        result = fx.parse_fixture(CHECKOV, 'empty_nothing_scanned.json')
        self.assertIs(result.format_valid, True)
        self.assertEqual(result.findings, [])
        self.assertIsNone(result.scan_complete)
        self.assertFalse(result.may_close_old)

    def test_files_checkov_could_not_parse_mean_it_cannot_close(self):
        result = fx.parse_fixture(CHECKOV, 'findings_parsing_errors.json')
        self.assertEqual(len(result.findings), 1)
        self.assertIsNone(result.scan_complete)
        self.assertTrue(any('parse' in d for d in result.diagnostics), result.diagnostics)

    def test_a_framework_without_a_summary_cannot_close(self):
        doc = _fixture_json(CHECKOV, 'findings.json')
        del doc['summary']
        result = _parse(CHECKOV, doc)
        self.assertEqual(len([f for f in result.findings if f.suppression is None]), 4)
        self.assertIsNone(result.scan_complete)


class CheckovRejectionTests(unittest.TestCase):
    def test_not_checkov_output(self):
        for payload in ({'unrelated': True}, [{'unrelated': True}], {'Results': []}, [],
                        {'check_type': 'terraform', 'results': {'failed_checks': 'x'}},
                        {'check_type': 'terraform', 'results': {'failed_checks': [{'check_name': 'no id'}]}}):
            with self.subTest(payload=payload):
                result = _parse(CHECKOV, payload)
                self.assertIs(result.format_valid, False, result.diagnostics)
                self.assertEqual(result.findings, [])
                with self.assertRaises(ParseError):
                    _predefined_parsers()[CHECKOV].parse(io.BytesIO(json.dumps(payload).encode()), 'x.json')

    def test_truncated_json_raises_parse_error_from_parse(self):
        with self.assertRaises(ParseError):
            _predefined_parsers()[CHECKOV].parse(io.BytesIO(b'{"check_type": "terraform", "res'), 'x.json')


class KicsMappingTests(unittest.TestCase):
    def setUp(self):
        self.result = fx.parse_fixture(KICS, 'findings.json')
        self.findings = _by_uid(self.result.findings)

    def test_one_finding_per_file_result(self):
        self.assertEqual(len(self.result.findings), 5)
        self.assertEqual(len(self.findings), 5)

    def test_identity_is_query_file_and_kics_similarity_id(self):
        uid = ('b2e8752c-3497-4255-98d2-e4ae5b46bbf5|storage/main.tf|'
               '0d1c4f8b33b3a5b2f0c8e3e4d9ab8fe2a6b7c9d0e1f2a3b4c5d6e7f8a9b0c1d2')
        f = self.findings[uid]
        self.assertEqual(f.title, 'S3 Bucket Without Server-side-encryption')
        self.assertEqual(f.severity, 'High')
        self.assertEqual(f.file_path, 'storage/main.tf')
        self.assertEqual(f.line, 1)
        self.assertEqual(f.cwe, '311')
        self.assertEqual(f.refs, 'https://registry.example.invalid/aws_s3_bucket#server_side_encryption_configuration')
        self.assertIn('Encryption', f.description)
        self.assertIn("'server_side_encryption_configuration' is undefined or null", f.description)
        self.assertIn('should be defined and not null', f.mitigation)

    def test_the_same_query_on_two_resources_is_two_findings(self):
        s3 = [f for f in self.findings.values() if f.title == 'S3 Bucket Without Server-side-encryption']
        self.assertEqual(sorted(f.line for f in s3), [1, 11])

    def test_a_stated_remediation_is_the_mitigation(self):
        f = next(f for f in self.findings.values() if f.title == 'Security Group Rule With Unrestricted SSH')
        self.assertEqual(f.mitigation, "Restrict cidr_blocks to the bastion's admin network")
        self.assertEqual(f.line, 9)

    def test_tags_and_class(self):
        for f in self.findings.values():
            self.assertIn('kics', f.tags)
            self.assertIn('iac', f.tags)
        secret = next(f for f in self.findings.values() if f.title.startswith('Passwords And Secrets'))
        self.assertEqual(scan_class_from_tags(secret.tags), CLASS_SECRET)
        misconfig = [f for f in self.findings.values() if f is not secret]
        self.assertTrue(all(scan_class_from_tags(f.tags) == CLASS_MISCONFIGURATION for f in misconfig))

    def test_severity_table(self):
        severities = sorted(f.severity for f in self.findings.values())
        self.assertEqual(severities, ['High', 'High', 'High', 'Info', 'Low'])  # TRACE reads as Info

    def test_an_unknown_word_reads_as_info_with_a_warning(self):
        doc = _fixture_json(KICS, 'findings.json')
        doc['queries'][2]['severity'] = 'URGENT'
        with self.assertLogs('services.parsers.severity_words', level='WARNING') as logs:
            result = _parse(KICS, doc)
        f = next(f for f in result.findings if f.title == 'Healthcheck Instruction Missing')
        self.assertEqual(f.severity, 'Info')
        self.assertIn("'urgent': 1", logs.records[0].getMessage())

    def test_row_order_does_not_change_the_result(self):
        doc = _fixture_json(KICS, 'findings.json')
        forward = {u: (f.severity, f.title, f.line) for u, f in _by_uid(_parse(KICS, doc).findings).items()}
        doc['queries'].reverse()
        for query in doc['queries']:
            query['files'].reverse()
        backward = {u: (f.severity, f.title, f.line) for u, f in _by_uid(_parse(KICS, doc).findings).items()}
        self.assertEqual(forward, backward)

    def test_without_a_similarity_id_the_search_key_identifies(self):
        doc = _fixture_json(KICS, 'findings.json')
        for query in doc['queries']:
            for item in query['files']:
                item.pop('similarity_id', None)
        findings = _parse(KICS, doc).findings
        self.assertEqual(len(_by_uid(findings)), 5)
        self.assertIn('b2e8752c-3497-4255-98d2-e4ae5b46bbf5|storage/main.tf|aws_s3_bucket[data]',
                      _by_uid(findings))

    def test_results_sharing_a_similarity_id_and_line_stay_apart(self):
        # PARSE-04 (DefectDojo's many_findings.json): KICS reports four "RBAC
        # Wildcard In Rule" results on one line with one similarity_id; only the
        # expected/actual values say which rule field holds the wildcard. They
        # are four issues, not one (the BUG-06 lesson).
        base = {'file_name': 'charts/rbac.yaml', 'similarity_id': 'abc123', 'line': 20,
                'search_key': 'metadata.name={{x}}.rules', 'issue_type': 'IncorrectValue'}
        fields = ('rules[0].apiGroups', 'rules[0].resources', 'rules[0].verbs', 'rules[1].verbs')
        doc = _fixture_json(KICS, 'empty.json')
        doc['queries'] = [{
            'query_name': 'RBAC Wildcard In Rule', 'query_id': '6b896afb', 'severity': 'MEDIUM',
            'category': 'Access Control', 'platform': 'Kubernetes',
            'files': [dict(base, expected_value=f'{f} should not contain a wildcard',
                           actual_value=f'{f} contains a wildcard') for f in fields]}]
        findings = _by_uid(_parse(KICS, doc).findings)
        self.assertEqual(len(findings), 4)
        self.assertTrue(all(u.startswith('6b896afb|charts/rbac.yaml|abc123|') for u in findings))
        # The identity follows the result, not its line or its place in the report.
        doc['queries'][0]['files'].reverse()
        for item in doc['queries'][0]['files']:
            item['line'] = 42
        self.assertEqual(sorted(_by_uid(_parse(KICS, doc).findings)), sorted(findings))


class KicsCompletenessTests(unittest.TestCase):
    def test_a_complete_run_closes(self):
        self.assertIs(fx.parse_fixture(KICS, 'findings.json').scan_complete, True)
        clean = fx.parse_fixture(KICS, 'empty.json')
        self.assertEqual(clean.findings, [])
        self.assertIs(clean.scan_complete, True)

    def test_a_run_that_scanned_no_files_cannot_close(self):
        result = fx.parse_fixture(KICS, 'empty_nothing_scanned.json')
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)

    def test_failed_files_or_queries_mean_it_cannot_close(self):
        for counter in ('files_failed_to_scan', 'queries_failed_to_execute'):
            with self.subTest(counter=counter):
                doc = _fixture_json(KICS, 'findings.json')
                doc[counter] = 2
                result = _parse(KICS, doc)
                self.assertEqual(len(result.findings), 5)
                self.assertIsNone(result.scan_complete)
                self.assertTrue(any(counter in d for d in result.diagnostics), result.diagnostics)

    def test_not_kics_output(self):
        for payload in ({'unrelated': True}, {'queries': 'x'}, {'queries': [{'query_name': 'x', 'files': 'y'}]},
                        _fixture_json(CHECKOV, 'findings.json')):
            with self.subTest(payload=str(payload)[:40]):
                result = _parse(KICS, payload)
                self.assertIs(result.format_valid, False, result.diagnostics)
                with self.assertRaises(ParseError):
                    _predefined_parsers()[KICS].parse(io.BytesIO(json.dumps(payload).encode()), 'x.json')


class IacClassificationTests(unittest.TestCase):
    """IaC findings name a file and a line, so they show as code: 'sast'.
    Without checkov/kics in the SAST tool list they fell through to 'os'."""

    def test_checkov_findings_classify_as_code(self):
        for f in fx.parse_fixture(CHECKOV, 'findings_multi_framework.json').findings:
            with self.subTest(uid=f.unique_id_from_tool):
                self.assertEqual(_classify(f, CHECKOV), 'sast')

    def test_kics_findings_classify_as_code_and_secrets_as_secrets(self):
        for f in fx.parse_fixture(KICS, 'findings.json').findings:
            with self.subTest(uid=f.unique_id_from_tool):
                expected = 'secret' if 'secret' in f.tags else 'sast'
                self.assertEqual(_classify(f, KICS), expected)

    def test_the_iac_tag_classifies_whatever_the_scanner_row_is_called(self):
        f = fx.parse_fixture(CHECKOV, 'findings.json').findings[0]
        self.assertEqual(_classify(f, 'Infra checks'), 'sast')


class IacCatalogTests(unittest.TestCase):
    def test_both_close_old_findings(self):
        from services import scanner_catalog_service as catalog
        for key in (CHECKOV, KICS):
            with self.subTest(key=key):
                tool = SimpleNamespace(parser_definition_id=None, parser_key=key)
                self.assertEqual(catalog.closing_capability(tool), catalog.CLOSES)

    def test_catalog_category(self):
        from services.scanner_catalog_service import DEFAULT_SCANNERS
        entries = {name: (parser_key, category, aliases) for name, parser_key, category, aliases, _ in DEFAULT_SCANNERS}
        self.assertEqual(entries[CHECKOV], (CHECKOV, 'iac', ()))
        self.assertEqual(entries[KICS], (KICS, 'iac', ()))


if __name__ == '__main__':
    unittest.main()
