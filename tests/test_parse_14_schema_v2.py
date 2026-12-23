"""PARSE-14 part 1: the custom-parser definition schema v2 (closed vocabulary) and its interpreter.

Every transform, every rejection, the output-field set, the size limits, and that a v1 definition reads exactly as it
did (the v2 branch runs only for `schema_version == 2`). Fixtures are synthetic (`tests/fixtures/parser_builder/`).
"""
import copy
import io
import json
import os
import sys
import types
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import parser_definition_schema as schema  # noqa: E402
from services.parsers import ParseError  # noqa: E402
from services.parsers.universal import UniversalParser  # noqa: E402
from services.parsers.universal_v2 import run_definition  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'parser_builder')


def fixture(name):
    with open(os.path.join(FIXTURES, name), 'rb') as fh:
        return fh.read()


def trivy_doc():
    return {
        'schema_version': 2,
        'file_format': 'json',
        'sections': [
            {
                'name': 'vulnerabilities',
                'findings_path': '$.Results[*].Vulnerabilities[*]',
                'scan_class': 'vulnerability',
                'fields': {
                    'title': {'path': 'Title', 'transforms': [{'op': 'default', 'value': '{VulnerabilityID}'}]},
                    'severity': {'path': 'Severity'},
                    'description': 'Description',
                    'cve': {'path': 'VulnerabilityID', 'transforms': [{'op': 'cve_id'}]},
                    'advisory_id': {'path': 'VulnerabilityID', 'transforms': [{'op': 'ghsa_id'}]},
                    'cwe': {'path': 'CweIDs', 'transforms': [{'op': 'first'}, {'op': 'cwe_number'}]},
                    'component_name': 'PkgName',
                    'component_version': 'InstalledVersion',
                    'file_path': {'scope': 'ancestor', 'depth': 1, 'path': 'Target'},
                    'mitigation': {'path': 'FixedVersion', 'transforms': [{'op': 'prefix', 'value': 'Upgrade to '}]},
                    'refs': {'path': 'References', 'transforms': [{'op': 'join', 'sep': '\n'}]},
                    'cvssv3_score': {'path': 'CVSS.nvd.V3Score', 'transforms': [{'op': 'number'}]},
                    'unique_id': {'concat': ['{ancestor:1:Target}', '|', '{VulnerabilityID}', '|', '{PkgName}']},
                },
                'severity': {'mapping': {'CRITICAL': 'Critical', 'HIGH': 'High', 'MEDIUM': 'Medium', 'LOW': 'Low'},
                             'unknown': 'Info'},
            },
            {
                'name': 'misconfigurations',
                'findings_path': '$.Results[*].Misconfigurations[*]',
                'scan_class': 'misconfiguration',
                'fields': {
                    'title': 'Title',
                    'severity': 'Severity',
                    'description': 'Description',
                    'mitigation': 'Resolution',
                    'file_path': {'scope': 'ancestor', 'depth': 1, 'path': 'Target'},
                    'line': {'path': 'CauseMetadata.StartLine', 'transforms': [{'op': 'int'}]},
                    'unique_id': {'concat': ['{ancestor:1:Target}', '|', '{ID}']},
                },
                'severity': {'mapping': {'HIGH': 'High', 'LOW': 'Low'}, 'unknown': 'Info'},
            },
        ],
        'dedup_fields': ['unique_id_from_tool'],
        'tags': ['trivy-like'],
    }


def minimal_doc(**overrides):
    doc = {
        'schema_version': 2,
        'file_format': 'json',
        'sections': [{
            'name': 'issues',
            'findings_path': '$.issues[*]',
            'scan_class': 'vulnerability',
            'fields': {'title': 'rule', 'severity': 'level', 'description': 'message',
                       'file_path': {'path': 'file', 'transforms': [{'op': 'file_line', 'part': 'file'}]},
                       'line': {'path': 'file', 'transforms': [{'op': 'file_line', 'part': 'line'}]},
                       'unique_id': {'concat': ['{rule}', '|', '{file}']}},
            'severity': {'mapping': {'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low'},
                         'unknown': 'Info'},
        }],
        'dedup_fields': ['unique_id_from_tool'],
    }
    doc.update(overrides)
    return doc


def one_field(spec, content, path='$.items[*]', **extra_fields):
    """A one-section document whose `description` is mapped by `spec` (title and severity are constants)."""
    fields = {'title': {'const': 't'}, 'severity': {'const': 'High'}, 'description': spec}
    fields.update(extra_fields)
    doc = {'schema_version': 2, 'file_format': 'json',
           'sections': [{'name': 's', 'findings_path': path, 'scan_class': 'vulnerability', 'fields': fields,
                         'severity': {'mapping': {}, 'unknown': 'Info'}}],
           'dedup_fields': ['title']}
    return doc


def definition(doc, name='custom-v2'):
    """A stand-in for the stored row: the attributes the interpreter and dedup read."""
    return types.SimpleNamespace(name=name, is_active=True, schema_version=2, definition=doc,
                                 file_format=doc['file_format'], findings_path=None, field_mappings=None,
                                 severity_mapping=None, dedup_fields=doc.get('dedup_fields') or [])


# ---------------------------------------------------------------------------
# Validator
# ---------------------------------------------------------------------------

class ValidatorTests(unittest.TestCase):

    def assertRejects(self, doc, fragment):
        problems = schema.validate(doc)
        self.assertTrue(problems, f'expected a rejection mentioning {fragment!r}')
        joined = ' | '.join(f'{p.path}: {p.message}' for p in problems)
        self.assertIn(fragment, joined, joined)
        with self.assertRaises(schema.SchemaError):
            schema.check(doc)

    def test_the_trivy_like_document_is_valid(self):
        self.assertEqual(schema.validate(trivy_doc()), [])
        self.assertEqual(schema.validate(minimal_doc()), [])

    def test_the_document_must_be_an_object_of_version_2(self):
        self.assertRejects([], 'object')
        self.assertRejects({'schema_version': 1, 'file_format': 'json', 'sections': []}, 'schema_version')
        self.assertRejects({'schema_version': 2, 'file_format': 'yaml', 'sections': []}, 'file_format')
        self.assertRejects(minimal_doc(extra='x'), 'extra')

    def test_sections_are_bounded_and_named_once(self):
        self.assertRejects(minimal_doc(sections=[]), 'sections')
        doc = minimal_doc()
        doc['sections'] = [dict(doc['sections'][0], name=f's{i}') for i in range(schema.MAX_SECTIONS + 1)]
        self.assertRejects(doc, 'sections')
        doc = minimal_doc()
        doc['sections'] = [doc['sections'][0], copy.deepcopy(doc['sections'][0])]
        self.assertRejects(doc, 'name')

    def test_section_requires_title_severity_and_a_known_class(self):
        doc = minimal_doc()
        del doc['sections'][0]['fields']['title']
        self.assertRejects(doc, 'title')
        doc = minimal_doc()
        del doc['sections'][0]['fields']['severity']
        self.assertRejects(doc, 'severity')
        doc = minimal_doc()
        doc['sections'][0]['scan_class'] = 'malware'
        self.assertRejects(doc, 'scan_class')

    def test_output_fields_come_from_the_closed_set(self):
        doc = minimal_doc()
        doc['sections'][0]['fields']['verified'] = {'const': 'true'}
        self.assertRejects(doc, 'verified')
        doc = minimal_doc()
        doc['sections'][0]['fields']['scanner_evidence'] = 'x'
        self.assertRejects(doc, 'scanner_evidence')
        for name in schema.OUTPUT_FIELDS:
            self.assertNotIn(name, ('scanner_evidence', 'cve_record', 'suppression', 'verified', 'dast_evidence',
                                    'tags', 'scanner_severity', 'sast_identity'))

    def test_paths_must_compile(self):
        doc = minimal_doc()
        doc['sections'][0]['findings_path'] = '$.issues[*'
        self.assertRejects(doc, 'findings_path')
        doc = minimal_doc()
        doc['sections'][0]['fields']['title'] = {'path': 'a[['}
        self.assertRejects(doc, 'title')
        doc = minimal_doc(file_format='xml')
        doc['sections'][0]['findings_path'] = '/absolute/path'
        self.assertRejects(doc, 'findings_path')
        doc = minimal_doc(file_format='csv')
        self.assertRejects(doc, 'findings_path')   # a CSV section has no findings path
        doc = minimal_doc()
        doc['sections'][0]['findings_path'] = '$.issues[?(@.level=="high")]'
        self.assertRejects(doc, 'findings_path')   # K7: no filter expressions

    def test_a_field_names_exactly_one_source(self):
        doc = minimal_doc()
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'const': 'b'}
        self.assertRejects(doc, 'title')
        doc = minimal_doc()
        doc['sections'][0]['fields']['title'] = {'transforms': []}
        self.assertRejects(doc, 'title')
        doc = minimal_doc()
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'scope': 'parent'}
        self.assertRejects(doc, 'scope')
        doc = minimal_doc()
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'scope': 'ancestor', 'depth': schema.MAX_ANCESTOR_DEPTH + 1}
        self.assertRejects(doc, 'depth')
        doc = minimal_doc(file_format='csv')
        doc['sections'][0]['findings_path'] = None
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'scope': 'ancestor', 'depth': 1}
        self.assertRejects(doc, 'ancestor')

    def test_transforms_are_a_closed_vocabulary_with_checked_parameters(self):
        doc = minimal_doc()
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'transforms': [{'op': 'regex', 'pattern': '.*'}]}
        self.assertRejects(doc, 'regex')
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'transforms': [{'op': 'split'}]}
        self.assertRejects(doc, 'sep')
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'transforms': [{'op': 'lower', 'value': 'x'}]}
        self.assertRejects(doc, 'value')
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'transforms': [{'op': 'truncate', 'length': 0}]}
        self.assertRejects(doc, 'length')
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'transforms': [{'op': 'file_line', 'part': 'column'}]}
        self.assertRejects(doc, 'part')
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'transforms': [{'op': 'trim'}] * (schema.MAX_TRANSFORMS + 1)}
        self.assertRejects(doc, 'transforms')
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'transforms': [{'op': 'map', 'table': {'a': 'b'}, 'default': 'c'}]}
        self.assertEqual(schema.validate(doc), [])
        self.assertEqual(set(schema.TRANSFORMS), {
            'first', 'join', 'split', 'strip_prefix', 'strip_suffix', 'prefix', 'suffix', 'lower', 'upper', 'trim',
            'number', 'int', 'default', 'cve_id', 'cwe_number', 'ghsa_id', 'file_line', 'severity_from_cvss',
            'truncate', 'url_host', 'map'})

    def test_concat_templates_are_checked(self):
        doc = minimal_doc()
        doc['sections'][0]['fields']['unique_id'] = {'concat': ['{rule']}
        self.assertRejects(doc, 'unique_id')
        doc['sections'][0]['fields']['unique_id'] = {'concat': ['{ancestor:x:rule}']}
        self.assertRejects(doc, 'unique_id')
        doc['sections'][0]['fields']['unique_id'] = {'concat': ['{rule}'] * (schema.MAX_CONCAT_PARTS + 1)}
        self.assertRejects(doc, 'concat')
        doc['sections'][0]['fields']['unique_id'] = {'concat': []}
        self.assertRejects(doc, 'concat')

    def test_severities_come_from_the_allowed_set(self):
        doc = minimal_doc()
        doc['sections'][0]['severity'] = {'mapping': {'high': 'Severe'}, 'unknown': 'Info'}
        self.assertRejects(doc, 'Severe')
        doc['sections'][0]['severity'] = {'mapping': {}, 'unknown': 'None'}
        self.assertRejects(doc, 'unknown')
        doc['sections'][0]['severity'] = {'mapping': {str(i): 'Low' for i in range(schema.MAX_SEVERITY_MAPPING + 1)}}
        self.assertRejects(doc, 'mapping')

    def test_dedup_fields_are_mapped_and_never_volatile(self):
        doc = minimal_doc(dedup_fields=['severity'])
        self.assertRejects(doc, 'severity')
        doc = minimal_doc(dedup_fields=['description'])
        self.assertRejects(doc, 'description')
        doc = minimal_doc(dedup_fields=['component_name'])
        self.assertRejects(doc, 'component_name')        # not mapped by any section
        doc = minimal_doc(dedup_fields=[])
        self.assertRejects(doc, 'dedup_fields')
        doc = minimal_doc(dedup_fields=['title', 'file_path', 'line', 'cwe', 'cve', 'component_name', 'unique_id_from_tool'])
        self.assertRejects(doc, 'dedup_fields')
        doc = minimal_doc(dedup_fields=['title', 'file_path', 'line'])
        self.assertEqual(schema.validate(doc), [])

    def test_tags_and_size_are_bounded(self):
        doc = minimal_doc(tags=['Bad Tag'])
        self.assertRejects(doc, 'tags')
        doc = minimal_doc(tags=['t'] * (schema.MAX_TAGS + 1))
        self.assertRejects(doc, 'tags')
        doc = minimal_doc()
        doc['sections'][0]['fields']['description'] = {'const': 'x' * schema.MAX_DEFINITION_BYTES}
        self.assertRejects(doc, 'bytes')

    def test_identity_fields_name_what_decides_a_hash(self):
        fields = schema.identity_fields(trivy_doc())
        self.assertEqual(fields['dedup_fields'], ['unique_id_from_tool'])
        self.assertEqual([s['name'] for s in fields['sections']], ['vulnerabilities', 'misconfigurations'])
        self.assertEqual(fields['sections'][0]['findings_path'], '$.Results[*].Vulnerabilities[*]')
        self.assertIn('unique_id', fields['sections'][0]['fields'])
        self.assertNotIn('description', fields['sections'][0]['fields'])
        # The same document with another description mapping has the same identity.
        other = trivy_doc()
        other['sections'][0]['fields']['description'] = 'Title'
        self.assertEqual(schema.identity_fields(other), fields)
        other['dedup_fields'] = ['title', 'file_path']
        self.assertNotEqual(schema.identity_fields(other), fields)

    def test_is_v2_reads_the_row_not_the_document_alone(self):
        self.assertTrue(schema.is_v2(definition(minimal_doc())))
        self.assertFalse(schema.is_v2(types.SimpleNamespace(schema_version=1, definition=minimal_doc())))
        self.assertFalse(schema.is_v2(types.SimpleNamespace(schema_version=2, definition=None)))
        self.assertFalse(schema.is_v2(types.SimpleNamespace(name='v1')))   # a row without the columns at all


# ---------------------------------------------------------------------------
# Interpreter: documents end to end
# ---------------------------------------------------------------------------

class TrivyLikeTests(unittest.TestCase):

    def setUp(self):
        self.run = run_definition(trivy_doc(), fixture('trivy-like.json'), 'trivy-like.json', scanner='trivy-like')
        self.by_uid = {f.unique_id_from_tool: f for f in self.run.findings}

    def test_both_sections_are_read_with_their_parent_context(self):
        self.assertEqual(self.run.section_counts, {'vulnerabilities': 3, 'misconfigurations': 2})
        self.assertEqual(len(self.run.findings), 5)
        self.assertEqual(sorted(self.by_uid), ['Java|CVE-2024-0001|org.example:lib-a',
                                               'Java|CVE-2024-0002|org.example:lib-b',
                                               'Java|GHSA-gq96-8w38-hhj2|org.example:lib-c',
                                               'app/Dockerfile|DS002', 'app/Dockerfile|DS026'])
        self.assertEqual(self.by_uid['Java|CVE-2024-0001|org.example:lib-a'].file_path, 'Java')
        self.assertEqual(self.by_uid['app/Dockerfile|DS002'].file_path, 'app/Dockerfile')

    def test_transforms_shape_the_values(self):
        a = self.by_uid['Java|CVE-2024-0001|org.example:lib-a']
        self.assertEqual(a.cve, 'CVE-2024-0001')
        self.assertEqual(a.advisory_id, '')
        self.assertEqual(a.cwe, '120')
        self.assertEqual(a.mitigation, 'Upgrade to 1.2.4')
        self.assertEqual(a.refs, 'https://example.invalid/a\nhttps://example.invalid/b')
        self.assertEqual(a.cvssv3_score, 9.8)
        self.assertEqual(a.component_name, 'org.example:lib-a')
        c = self.by_uid['Java|GHSA-gq96-8w38-hhj2|org.example:lib-c']
        self.assertEqual(c.cve, '')
        self.assertEqual(c.advisory_id, 'GHSA-gq96-8w38-hhj2')
        self.assertEqual(c.cwe, '')
        self.assertEqual(c.mitigation, '')          # no FixedVersion: prefix of nothing is nothing
        self.assertIsNone(c.cvssv3_score)
        b = self.by_uid['Java|CVE-2024-0002|org.example:lib-b']
        self.assertEqual(b.refs, '')
        m = self.by_uid['app/Dockerfile|DS002']
        self.assertEqual(m.line, 3)
        self.assertEqual(m.mitigation, 'Add a USER instruction.')

    def test_severity_words_are_mapped_and_unknown_ones_counted(self):
        self.assertEqual(self.by_uid['Java|CVE-2024-0001|org.example:lib-a'].severity, 'Critical')
        self.assertEqual(self.by_uid['Java|CVE-2024-0002|org.example:lib-b'].severity, 'High')
        self.assertEqual(self.by_uid['Java|GHSA-gq96-8w38-hhj2|org.example:lib-c'].severity, 'Info')
        self.assertEqual(self.by_uid['app/Dockerfile|DS026'].severity, 'Low')
        self.assertEqual(dict(self.run.unrecognised), {'moderate': 1})
        self.assertEqual(self.by_uid['Java|CVE-2024-0001|org.example:lib-a'].scanner_severity, 'CRITICAL')

    def test_tags_carry_the_class_and_the_document_tags(self):
        self.assertEqual(self.by_uid['Java|CVE-2024-0001|org.example:lib-a'].tags, ['universal-parser', 'trivy-like'])
        self.assertEqual(self.by_uid['app/Dockerfile|DS002'].tags, ['universal-parser', 'misconfig', 'trivy-like'])

    def test_coverage_counts_filled_values(self):
        self.assertEqual(self.run.filled['title'], 5)
        self.assertEqual(self.run.filled['cve'], 2)
        self.assertEqual(self.run.filled['line'], 2)
        self.assertEqual(self.run.filled['cvssv3_score'], 2)
        self.assertEqual(self.run.filled['mitigation'], 3)     # one FixedVersion and two Resolutions

    def test_the_universal_parser_delegates_for_a_v2_row(self):
        parser = UniversalParser(definition(trivy_doc()))
        findings = parser.parse(io.BytesIO(fixture('trivy-like.json')), 'trivy-like.json')
        self.assertEqual(len(findings), 5)
        result = parser.parse_report(io.BytesIO(fixture('trivy-like.json')), 'trivy-like.json')
        self.assertTrue(result.format_valid)
        self.assertIsNone(result.scan_complete)      # a definition never proves a run finished
        self.assertFalse(result.may_close_old)


class DepCheckLikeTests(unittest.TestCase):

    def test_split_and_ancestor_read_the_package_out_of_the_parent(self):
        doc = {
            'schema_version': 2, 'file_format': 'json',
            'sections': [{
                'name': 'vulns', 'findings_path': '$.dependencies[*].vulnerabilities[*]', 'scan_class': 'vulnerability',
                'fields': {
                    'title': 'name',
                    'severity': {'path': 'cvssv3.baseScore', 'transforms': [{'op': 'severity_from_cvss'}]},
                    'description': 'description',
                    'cve': {'path': 'name', 'transforms': [{'op': 'cve_id'}]},
                    'cwe': {'path': 'cwes', 'transforms': [{'op': 'first'}, {'op': 'cwe_number'}]},
                    'component_name': {'scope': 'ancestor', 'depth': 1, 'path': 'fileName',
                                       'transforms': [{'op': 'split', 'sep': ':', 'index': 0}]},
                    'component_version': {'scope': 'ancestor', 'depth': 1, 'path': 'fileName',
                                          'transforms': [{'op': 'split', 'sep': ':', 'index': -1}]},
                    'cvssv3_score': {'path': 'cvssv3.baseScore', 'transforms': [{'op': 'number'}]},
                    'unique_id': {'concat': ['{ancestor:1:fileName}', '|', '{name}']},
                },
                'severity': {'mapping': {}, 'unknown': 'Info'},
            }],
            'dedup_fields': ['component_name', 'component_version', 'cve'],
        }
        self.assertEqual(schema.validate(doc), [])
        run = run_definition(doc, fixture('depcheck-like.json'), 'depcheck-like.json')
        self.assertEqual(len(run.findings), 3)
        by_uid = {f.unique_id_from_tool: f for f in run.findings}
        a = by_uid['authlib:1.7.0|CVE-2024-1111']
        self.assertEqual((a.component_name, a.component_version), ('authlib', '1.7.0'))
        self.assertEqual(a.severity, 'High')         # 8.1 through FIRST's scale, no mapping needed
        self.assertEqual(a.cwe, '863')
        self.assertEqual(by_uid['other:3.1.4|CVE-2024-3333'].severity, 'Critical')
        self.assertEqual(by_uid['authlib:1.7.0|CVE-2024-2222'].severity, 'Medium')
        self.assertEqual(dict(run.unrecognised), {})


class XmlAndCsvTests(unittest.TestCase):

    def test_xml_reads_elements_attributes_and_ancestors(self):
        doc = {
            'schema_version': 2, 'file_format': 'xml',
            'sections': [{
                'name': 'issues', 'findings_path': './/issue', 'scan_class': 'vulnerability',
                'fields': {
                    'title': 'name', 'severity': '@risk', 'description': 'details',
                    'file_path': 'location/@url',
                    'endpoint_method': 'location/@method',
                    'cwe': {'path': 'cwe', 'transforms': [{'op': 'cwe_number'}]},
                    'component_name': {'scope': 'ancestor', 'depth': 1, 'path': '@name'},
                    'unique_id': {'concat': ['{ancestor:1:@name}', '|', '{@id}']},
                },
                'severity': {'mapping': {'High': 'High', 'Informational': 'Info'}, 'unknown': 'Info'},
            }],
            'dedup_fields': ['unique_id_from_tool'],
        }
        self.assertEqual(schema.validate(doc), [])
        run = run_definition(doc, fixture('report.xml'), 'report.xml')
        self.assertEqual(len(run.findings), 2)
        first = run.findings[0]
        self.assertEqual(first.title, 'Missing security header')
        self.assertEqual(first.severity, 'High')
        self.assertEqual(first.file_path, 'https://app.example.invalid/login')
        self.assertEqual(first.endpoint_method, 'GET')
        self.assertEqual(first.cwe, '1021')
        self.assertEqual(first.component_name, 'app.example.invalid')
        self.assertEqual(first.unique_id_from_tool, 'app.example.invalid|101')
        self.assertEqual(run.findings[1].cwe, '')
        self.assertEqual(run.findings[1].severity, 'Info')

    def test_csv_reads_columns(self):
        doc = {
            'schema_version': 2, 'file_format': 'csv',
            'sections': [{
                'name': 'rows', 'scan_class': 'vulnerability',
                'fields': {
                    'title': 'Vulnerability', 'severity': 'Risk', 'description': 'Summary',
                    'file_path': {'path': 'Location', 'transforms': [{'op': 'url_host'}]},
                    'component_name': {'path': 'Package', 'transforms': [{'op': 'split', 'sep': '@', 'index': 0}]},
                    'component_version': {'path': 'Package', 'transforms': [{'op': 'split', 'sep': '@', 'index': 1}]},
                    'unique_id': '{Id}',
                },
                'severity': {'mapping': {'High': 'High', 'Medium': 'Medium', 'Low': 'Low'}, 'unknown': 'Info'},
            }],
            'dedup_fields': ['unique_id_from_tool'],
        }
        doc['sections'][0]['fields']['unique_id'] = 'Id'
        self.assertEqual(schema.validate(doc), [])
        run = run_definition(doc, fixture('report.csv'), 'report.csv')
        self.assertEqual([f.title for f in run.findings], ['Outdated TLS', 'Weak cipher', 'Old lib'])
        self.assertEqual(run.findings[0].file_path, 'host-a')
        self.assertEqual((run.findings[2].component_name, run.findings[2].component_version), ('lodash', '4.17.20'))
        self.assertEqual(run.findings[0].component_name, '')
        self.assertEqual([f.unique_id_from_tool for f in run.findings], ['A-1', 'A-2', 'A-3'])


# ---------------------------------------------------------------------------
# Interpreter: every transform on odd inputs
# ---------------------------------------------------------------------------

class TransformTests(unittest.TestCase):

    def values(self, field, spec, items):
        content = json.dumps({'items': items}).encode()
        doc = one_field({'const': ''}, content)
        doc['sections'][0]['fields'][field] = spec
        self.assertEqual(schema.validate(doc), [], schema.validate(doc))
        run = run_definition(doc, content, 'probe.json')
        return [getattr(f, schema.OUTPUT_TO_ATTRIBUTE.get(field, field)) for f in run.findings], run

    def test_first_join_split(self):
        out, _ = self.values('description', {'path': 'v', 'transforms': [{'op': 'first'}]},
                             [{'v': ['a', 'b']}, {'v': []}, {'v': 'plain'}, {'v': None}, {}])
        self.assertEqual(out, ['a', '', 'plain', '', ''])
        out, _ = self.values('description', {'path': 'v', 'transforms': [{'op': 'join', 'sep': ', '}]},
                             [{'v': ['a', 1, None]}, {'v': 'x'}, {'v': {'k': 1}}])
        self.assertEqual(out, ['a, 1', 'x', ''])
        out, _ = self.values('description', {'path': 'v', 'transforms': [{'op': 'split', 'sep': ':', 'index': 1}]},
                             [{'v': 'a:b:c'}, {'v': 'nocolon'}, {'v': ''}, {'v': 7}])
        self.assertEqual(out, ['b', '', '', ''])
        out, _ = self.values('description', {'path': 'v', 'transforms': [{'op': 'split', 'sep': ':', 'index': -1}]},
                             [{'v': 'a:b:c'}, {'v': 'nocolon'}])
        self.assertEqual(out, ['c', 'nocolon'])

    def test_affixes_and_case(self):
        out, _ = self.values('description', {'path': 'v', 'transforms': [
            {'op': 'strip_prefix', 'value': 'CWE-'}, {'op': 'suffix', 'value': '!'}]}, [{'v': 'CWE-79'}, {'v': '79'}, {'v': ''}])
        self.assertEqual(out, ['79!', '79!', ''])
        out, _ = self.values('description', {'path': 'v', 'transforms': [
            {'op': 'strip_suffix', 'value': '.jar'}, {'op': 'prefix', 'value': 'lib '}]}, [{'v': 'a.jar'}, {'v': 'b'}])
        self.assertEqual(out, ['lib a', 'lib b'])
        out, _ = self.values('description', {'path': 'v', 'transforms': [{'op': 'upper'}, {'op': 'trim'}]},
                             [{'v': '  mixed Case '}, {'v': 3}])
        self.assertEqual(out, ['MIXED CASE', '3'])
        out, _ = self.values('description', {'path': 'v', 'transforms': [{'op': 'lower'}]}, [{'v': 'ABC'}])
        self.assertEqual(out, ['abc'])

    def test_numbers(self):
        out, _ = self.values('cvssv3_score', {'path': 'v', 'transforms': [{'op': 'number'}]},
                             [{'v': 7.5}, {'v': '9.8'}, {'v': 'n/a'}, {'v': True}, {'v': None}, {'v': 11}])
        # 11 is a number, but not a CVSS score (CVSS-FINITE): the score field reads it as absent.
        self.assertEqual(out, [7.5, 9.8, None, None, None, None])
        out, _ = self.values('line', {'path': 'v', 'transforms': [{'op': 'int'}]},
                             [{'v': 12}, {'v': '13'}, {'v': '14.9'}, {'v': 'x'}, {'v': -1}, {'v': 2.0}])
        self.assertEqual(out, [12, 13, 14, None, None, 2])
        out, _ = self.values('line', {'path': 'v'}, [{'v': '15'}, {'v': 'fifteen'}, {'v': 16}])
        self.assertEqual(out, [15, None, 16])

    def test_default_and_const(self):
        out, _ = self.values('description', {'path': 'v', 'transforms': [{'op': 'default', 'value': 'none ({id})'}]},
                             [{'v': 'set', 'id': 1}, {'v': '', 'id': 2}, {'id': 3}, {'v': None, 'id': 4}])
        self.assertEqual(out, ['set', 'none (2)', 'none (3)', 'none (4)'])
        out, _ = self.values('description', {'const': 'fixed'}, [{}, {}])
        self.assertEqual(out, ['fixed', 'fixed'])

    def test_identifiers(self):
        out, _ = self.values('cve', {'path': 'v', 'transforms': [{'op': 'cve_id'}]},
                             [{'v': 'cve-2024-1234'}, {'v': 'CVE-2024-1234\n'}, {'v': 'GHSA-aaaa-bbbb-cccc'}, {'v': 'CVE-24-1'}])
        self.assertEqual(out, ['CVE-2024-1234', 'CVE-2024-1234', '', ''])
        out, _ = self.values('cwe', {'path': 'v', 'transforms': [{'op': 'cwe_number'}]},
                             [{'v': 'CWE-079'}, {'v': 89}, {'v': 'CWE-89: SQL Injection'}, {'v': 0}, {'v': 'none'}])
        self.assertEqual(out, ['79', '89', '89', '', ''])
        out, _ = self.values('advisory_id', {'path': 'v', 'transforms': [{'op': 'ghsa_id'}]},
                             [{'v': 'GHSA-GQ96-8W38-HHJ2'}, {'v': 'CVE-2024-1'}, {'v': 5}])
        self.assertEqual(out, ['GHSA-gq96-8w38-hhj2', '', ''])

    def test_file_line_url_host_truncate_map(self):
        out, _ = self.values('file_path', {'path': 'v', 'transforms': [{'op': 'file_line', 'part': 'file'}]},
                             [{'v': 'src/a.py:12'}, {'v': 'C:\\x\\b.cs:7'}, {'v': 'noline.go'}, {'v': 'a:b:3'}])
        self.assertEqual(out, ['src/a.py', 'C:\\x\\b.cs', 'noline.go', 'a:b'])
        out, _ = self.values('line', {'path': 'v', 'transforms': [{'op': 'file_line', 'part': 'line'}]},
                             [{'v': 'src/a.py:12'}, {'v': 'noline.go'}, {'v': 'a.py:12:4'}])
        self.assertEqual(out, [12, None, 12])
        out, _ = self.values('file_path', {'path': 'v', 'transforms': [{'op': 'url_host'}]},
                             [{'v': 'https://Host.Example:8443/p?q=1'}, {'v': 'host:443'}, {'v': 'plain'}, {'v': ''}])
        self.assertEqual(out, ['host.example', 'host', 'plain', ''])
        out, _ = self.values('description', {'path': 'v', 'transforms': [{'op': 'truncate', 'length': 3}]},
                             [{'v': 'abcdef'}, {'v': 'ab'}])
        self.assertEqual(out, ['abc', 'ab'])
        out, _ = self.values('description', {'path': 'v', 'transforms': [
            {'op': 'map', 'table': {'1': 'one', 'Two': 'two'}, 'default': 'other'}]},
                             [{'v': 1}, {'v': 'two'}, {'v': 'x'}, {'v': ''}])
        self.assertEqual(out, ['one', 'two', 'other', 'other'])

    def test_severity_from_cvss_feeds_the_severity_field(self):
        out, run = self.values('severity', {'path': 'score', 'transforms': [{'op': 'severity_from_cvss'}]},
                               [{'score': 9.0}, {'score': 4.0}, {'score': 0.5}, {'score': 'x'}, {'score': 0}])
        self.assertEqual(out, ['Critical', 'Medium', 'Low', 'Info', 'Info'])
        self.assertEqual(dict(run.unrecognised), {'': 1})      # x → no rating → the empty word, counted; 0 is Info

    def test_a_severity_word_that_is_itself_a_severity_needs_no_mapping(self):
        out, run = self.values('severity', {'path': 'v'}, [{'v': 'high'}, {'v': 'Critical'}, {'v': 'severe'}])
        self.assertEqual(out, ['High', 'Critical', 'Info'])
        self.assertEqual(dict(run.unrecognised), {'severe': 1})

    def test_a_list_or_object_left_at_the_end_reads_as_empty_and_is_noted(self):
        out, run = self.values('description', {'path': 'v'}, [{'v': ['a']}, {'v': {'k': 1}}, {'v': 'ok'}])
        self.assertEqual(out, ['', '', 'ok'])
        self.assertEqual(run.notes.get('description: list value (add first or join)'), 1)
        self.assertEqual(run.notes.get('description: nested object'), 1)
        self.assertEqual(run.filled['description'], 1)

    def test_ancestor_depth_counts_enclosing_objects_not_lists(self):
        content = json.dumps({'name': 'root', 'groups': [{'g': 'G1', 'items': [{'id': 1}, {'id': 2}]},
                                                         {'g': 'G2', 'items': [{'id': 3}]}]}).encode()
        doc = one_field({'scope': 'ancestor', 'depth': 1, 'path': 'g'}, content, path='$.groups[*].items[*]',
                        file_path={'scope': 'ancestor', 'depth': 2, 'path': 'name'},
                        refs={'scope': 'ancestor', 'depth': 3, 'path': 'name'})
        run = run_definition(doc, content, 'g.json')
        self.assertEqual([f.description for f in run.findings], ['G1', 'G1', 'G2'])
        self.assertEqual([f.file_path for f in run.findings], ['root', 'root', 'root'])
        self.assertEqual([f.refs for f in run.findings], ['', '', ''])

    def test_a_findings_path_that_matches_a_list_yields_its_elements(self):
        content = json.dumps({'items': [{'t': 'a'}, {'t': 'b'}]}).encode()
        doc = one_field({'path': 't'}, content, path='$.items')
        run = run_definition(doc, content, 'l.json')
        self.assertEqual(len(run.findings), 2)
        content = json.dumps({'items': 'not a list'}).encode()
        run = run_definition(doc, content, 'l.json')
        self.assertEqual(len(run.findings), 0)
        self.assertTrue(any('not an object' in n for n in run.notes))

    def test_missing_title_falls_back_and_is_not_counted_as_filled(self):
        content = json.dumps({'items': [{'x': 1}]}).encode()
        doc = one_field({'const': ''}, content)
        doc['sections'][0]['fields']['title'] = 'missing'
        run = run_definition(doc, content, 'm.json')
        self.assertEqual(run.findings[0].title, 'Universal Finding')
        self.assertEqual(run.filled.get('title', 0), 0)


# ---------------------------------------------------------------------------
# Rejections of the report itself, and v1 untouched
# ---------------------------------------------------------------------------

class ReportRejectionTests(unittest.TestCase):

    def test_invalid_payloads_are_parse_errors_not_crashes(self):
        doc = minimal_doc()
        xml_doc = minimal_doc(file_format='xml')
        xml_doc['sections'][0]['findings_path'] = './/issue'
        self.assertEqual(schema.validate(xml_doc), [])
        with self.assertRaises(ParseError):
            run_definition(doc, b'{not json', 'x.json')
        with self.assertRaises(ParseError):
            run_definition(xml_doc, b'<a><b></a>', 'x.xml')
        with self.assertRaises(ParseError):
            run_definition(xml_doc,
                           b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY e SYSTEM "file:///etc/passwd">]><a>&e;</a>', 'x.xml')
        parser = UniversalParser(definition(doc))
        ok, complete, diagnostics, _ = parser.describe_report(io.BytesIO(b'{not json'), 'x.json')
        self.assertFalse(ok)
        ok, complete, diagnostics, _ = parser.describe_report(io.BytesIO(b''), 'x.json')
        self.assertFalse(ok)
        ok, complete, diagnostics, _ = parser.describe_report(io.BytesIO(fixture('run-a.json')), 'x.json')
        self.assertTrue(ok)
        self.assertIsNone(complete)

    def test_an_invalid_document_is_refused_before_any_reading(self):
        doc = minimal_doc()
        doc['sections'][0]['fields']['title'] = {'path': 'a', 'transforms': [{'op': 'regex'}]}
        with self.assertRaises(schema.SchemaError):
            run_definition(doc, fixture('run-a.json'), 'run-a.json')

    def test_a_bom_and_a_text_stream_are_read(self):
        doc = minimal_doc()
        run = run_definition(doc, b'\xef\xbb\xbf' + fixture('run-a.json'), 'run-a.json')
        self.assertEqual(len(run.findings), 3)
        run = run_definition(doc, fixture('run-a.json').decode('utf-8'), 'run-a.json')
        self.assertEqual(len(run.findings), 3)


class V1UntouchedTests(unittest.TestCase):
    """A v1 definition reads as before: the v2 branch is not entered without `schema_version == 2`."""

    def test_v1_mock_without_the_new_columns_reads_exactly_as_before(self):
        mock_def = MagicMock(spec=['file_format', 'findings_path', 'field_mappings', 'severity_mapping', 'name'])
        mock_def.name = 'v1'
        mock_def.file_format = 'json'
        mock_def.findings_path = '$.Results[*].Vulnerabilities[*]'
        mock_def.field_mappings = {'title': 'Title', 'severity': 'Severity', 'description': 'Description',
                                   'cwe': 'CweIDs', 'cve': 'VulnerabilityID'}
        mock_def.severity_mapping = {'MODERATE': 'Medium'}
        findings = UniversalParser(mock_def).parse(io.BytesIO(fixture('trivy-like.json')), 'trivy-like.json')
        self.assertEqual(len(findings), 3)                               # one findings_path, no parent context
        self.assertEqual(findings[0].cwe, ['CWE-120', 'CWE-787'])          # v1 hands the list through; v2 does not
        self.assertEqual(findings[2].severity, 'Medium')
        self.assertEqual(findings[0].tags, ['universal-parser'])
        self.assertEqual(findings[0].file_path, '')

    def test_a_v1_row_with_the_new_columns_at_their_defaults_is_still_v1(self):
        row = types.SimpleNamespace(name='v1', is_active=True, schema_version=1, definition=None, file_format='csv',
                                    findings_path=None, field_mappings={'title': 'Vulnerability', 'severity': 'Risk'},
                                    severity_mapping={}, dedup_fields=[])
        findings = UniversalParser(row).parse(io.BytesIO(fixture('report.csv')), 'report.csv')
        self.assertEqual([f.title for f in findings], ['Outdated TLS', 'Weak cipher', 'Old lib'])
        self.assertEqual(findings[0].description, '')


if __name__ == '__main__':
    unittest.main()
