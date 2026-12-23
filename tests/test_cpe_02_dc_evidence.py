"""CPE-02 part 2 — what Dependency-Check says about how it matched a vulnerability, read into `scanner_evidence`.

Plan: internal plan CPE-02, §1 and Parça 2. Parser only, no database. The synthetic twin
pair is in `tests/fixtures/parsers-twins/Dependency Check Scan/` (not read by the identity lock or the contract test).
"""
import copy
import io
import json
import os
import random
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services.parsers import owasp_dep_check as dc  # noqa: E402
from services.parsers.cpe import is_synthetic, parse_cpe, repo_url  # noqa: E402

ROOT = os.path.dirname(os.path.abspath(__file__))
TWINS = os.path.join(ROOT, 'fixtures', 'parsers-twins', 'Dependency Check Scan')
REAL = os.path.join(ROOT, 'fixtures', 'parsers', 'Dependency Check Scan')


def _parse(raw, name='dc.json'):
    if isinstance(raw, (dict, list)):
        raw = json.dumps(raw)
    if isinstance(raw, str):
        raw = raw.encode('utf-8')
    return dc.DependencyCheckParser().parse(io.BytesIO(raw), name)


def _report(name):
    with open(name, 'rb') as fh:
        return fh.read()


def _twin(ext):
    return _parse(_report(os.path.join(TWINS, f'synthetic-cpe-evidence.{ext}')), f'twin.{ext}')


def _by_vuln(findings):
    return {(f.cve or f.advisory_id): f for f in findings}


def _dependency(vulns, **extra):
    dep = {'fileName': 'lib-1.0.jar', 'filePath': '/app/lib-1.0.jar',
           'packages': [{'id': 'pkg:maven/org.example/lib@1.0', 'confidence': 'HIGHEST'}], 'vulnerabilities': vulns}
    dep.update(extra)
    return {'reportSchema': '1.1', 'scanInfo': {'engineVersion': '12.1.0'}, 'projectInfo': {'name': 'p'},
            'dependencies': [dep]}


def _vuln(name='CVE-2026-11111', source='NVD', software=(), references=()):
    vuln = {'name': name, 'severity': 'HIGH', 'description': 'd', 'references': list(references),
            'vulnerableSoftware': [{'software': s} for s in software]}
    if source is not None:
        vuln['source'] = source
    return vuln


class CpeNameTestCase(unittest.TestCase):

    def test_cpe23_is_split_only_at_unescaped_colons(self):
        fields = parse_cpe(r'cpe:2.3:a:vendor:prod\:uct:1.0\:beta:*:*:*:*:*:*:*')
        self.assertEqual((fields['vendor'], fields['product'], fields['version']), ('vendor', 'prod:uct', '1.0:beta'))
        fields = parse_cpe(r'cpe:2.3:a:*:yargs-parser:\<13.1.2\|\>\=14.0.0:*:*:*:*:*:*:*')
        self.assertEqual(fields['version'], '<13.1.2|>=14.0.0')
        self.assertEqual(parse_cpe(r'cpe:2.3:a:v:p\\:1:*:*:*:*:*:*:*')['product'], 'p\\')

    def test_cpe22_uri_is_percent_decoded_and_its_packed_edition_unpacked(self):
        fields = parse_cpe('cpe:/a:apache:commons%2dtext:1.9')
        self.assertEqual((fields['format'], fields['product'], fields['version'], fields['update']),
                         ('2.2', 'commons-text', '1.9', '*'))
        fields = parse_cpe('cpe:/a:hp:insight_diagnostics:7.4.0.1570::~~online~win2003~x64~')
        self.assertEqual((fields['edition'], fields['sw_edition'], fields['target_sw'], fields['target_hw']),
                         ('*', 'online', 'win2003', 'x64'))

    def test_what_is_not_a_cpe_is_none(self):
        for text in (None, 7, '', '   ', 'cpe:2.3:a:only:four', 'cpe:2.3:x:v:p:1:*:*:*:*:*:*:*', 'pkg:maven/a/b@1',
                     'cpe:2.3:a::p:1:*:*:*:*:*:*:*', 'cpe:/a:v:p:1:2:3:4:5', 'cpe:2.3:' + 'a' * 2000):
            with self.subTest(text=text):
                self.assertIsNone(parse_cpe(text))

    def test_synthetic_names(self):
        self.assertTrue(is_synthetic(parse_cpe('cpe:2.3:a:*:yargs-parser:5.0.0:*:*:*:*:*:*:*')))
        self.assertTrue(is_synthetic(parse_cpe(r'cpe:2.3:a:npm:pkg:\<1.2:*:*:*:*:*:*:*')))
        self.assertFalse(is_synthetic(parse_cpe('cpe:2.3:a:elastic:elasticsearch:*:*:*:*:*:*:*:*')))
        self.assertTrue(is_synthetic(None))


class RepoUrlTestCase(unittest.TestCase):

    def test_forms_of_one_repository(self):
        for url in ('https://github.com/Elastic/Elasticsearch', 'https://github.com/elastic/elasticsearch.git',
                    'scm:git:git@github.com:elastic/elasticsearch.git', 'git+https://github.com/elastic/elasticsearch',
                    'https://github.com/elastic/elasticsearch/commit/0123abc',
                    'https://github.com/elastic/elasticsearch/pull/11801',
                    'https://github.com/elastic/elasticsearch/security/advisories/GHSA-aaaa-bbbb-cccc',
                    'https://github.com/elastic/elasticsearch/releases/tag/v8.19.22', 'github.com/elastic/elasticsearch'):
            with self.subTest(url=url):
                self.assertEqual(repo_url(url), 'github.com/elastic/elasticsearch')

    def test_apache_git_hosts_are_their_github_mirror(self):
        for url in ('scm:git:https://git-wip-us.apache.org/repos/asf/thrift.git',
                    'https://gitbox.apache.org/repos/asf/thrift.git', 'https://git-wip-us.apache.org/repos/asf?p=thrift.git',
                    'https://git.apache.org/thrift.git'):
            with self.subTest(url=url):
                self.assertEqual(repo_url(url), 'github.com/apache/thrift')

    def test_gitlab_project_paths(self):
        self.assertEqual(repo_url('https://gitlab.com/group/sub/project/-/commit/abc'), 'gitlab.com/group/sub/project')
        self.assertEqual(repo_url('git@gitlab.com:group/project.git'), 'gitlab.com/group/project')

    def test_what_names_no_repository(self):
        for url in (None, '', 'https://www.elastic.co', 'https://github.com/advisories/GHSA-p9pc-299p-vxgp',
                    'https://github.com/elastic', 'https://nvd.nist.gov/vuln/detail/CVE-2026-1', 'http://[::1'):
            with self.subTest(url=url):
                self.assertIsNone(repo_url(url))


class TwinTestCase(unittest.TestCase):

    def test_json_and_xml_give_the_same_findings_and_evidence(self):
        as_json, as_xml = _twin('json'), _twin('xml')
        self.assertEqual(len(as_json), 5)
        for left, right in zip(as_json, as_xml):
            with self.subTest(finding=left.title):
                self.assertEqual((left.title, left.unique_id_from_tool, left.tags, left.component_name),
                                 (right.title, right.unique_id_from_tool, right.tags, right.component_name))
                self.assertIsNotNone(left.scanner_evidence)
                self.assertEqual(left.scanner_evidence, right.scanner_evidence)

    def test_the_rest_client_case(self):
        e = _by_vuln(_twin('xml'))['CVE-2026-94398'].scanner_evidence
        self.assertEqual((e['v'], e['vuln_source'], e['matched_known']), (1, 'NVD', True))
        self.assertEqual([(c['vendor'], c['product'], c['confidence']) for c in e['dependency_cpes']],
                         [('elastic', 'elasticsearch', 'HIGHEST'), ('elasticsearch', 'elasticsearch', 'LOW')])
        self.assertNotIn('kibana', json.dumps(e['dependency_cpes']), 'suppressedVulnerabilityIds are not read')
        self.assertEqual(e['purls'][0]['id'], 'pkg:maven/org.elasticsearch.client/elasticsearch-rest-client@8.18.8')
        self.assertEqual(e['matched'], [{'cpe': 'cpe:2.3:a:elastic:elasticsearch:*:*:*:*:*:*:*:*', 'part': 'a',
                                         'vendor': 'elastic', 'product': 'elasticsearch', 'version': '*',
                                         'versionStartIncluding': '8.12.0', 'versionEndExcluding': '8.19.22'}])
        self.assertEqual(e['repo_hints'], ['github.com/elastic/elasticsearch'])
        self.assertEqual(set(e['file_digests']), {'sha1', 'sha256'})
        # The OSS Index reference names the server package: shown, never a claim for the client.
        self.assertNotIn('ossindex_claim', e)
        self.assertEqual(e['ossindex_other'], [{'type': 'maven', 'name': 'org.elasticsearch/elasticsearch'}])
        matches = e['cve_matches']
        self.assertEqual(matches['products'], ['elastic:elasticsearch', 'elastic:kibana'])
        self.assertEqual((len(matches['entries']), matches['truncated'], matches['product_count']), (4, False, 2))
        self.assertNotIn('linux', json.dumps(matches), 'an operating system entry with vulnerable=false is left out')
        kibana = [m for m in matches['entries'] if m['product'] == 'kibana'][0]
        self.assertEqual((kibana['versionStartExcluding'], kibana['versionEndIncluding']), ('8.0.0', '8.19.21'))

    def test_an_oss_index_claim_names_the_finding_package(self):
        e = _by_vuln(_twin('json'))['CVE-2026-90001'].scanner_evidence
        self.assertEqual(e['vuln_source'], 'OSSINDEX')
        self.assertEqual(e['ossindex_claim'], {'type': 'maven', 'name': 'org.elasticsearch.client/elasticsearch-rest-client'})
        self.assertTrue(e['matched'][0]['synthetic'])
        self.assertNotIn('cve_matches', e, 'only an NVD vulnerability states the CVE\'s NVD entries')

    def test_date_shaped_bound_and_the_scm_hint(self):
        e = _by_vuln(_twin('json'))['CVE-2021-24028'].scanner_evidence
        self.assertEqual(e['matched'][0]['versionEndExcluding'], '2021.02.22.00')
        self.assertEqual(e['repo_hints'], ['github.com/apache/thrift'])
        self.assertEqual(e['file_digests'], {'sha1': '89abcdef0123456789abcdef0123456789abcdef'})

    def test_an_escaped_npm_range_is_synthetic_and_never_a_cve_match(self):
        e = _by_vuln(_twin('xml'))['GHSA-p9pc-299p-vxgp'].scanner_evidence
        self.assertEqual(e['vuln_source'], 'NPM')
        self.assertEqual((e['matched'][0]['version'], e['matched'][0]['synthetic']), ('<13.1.2|>=14.0.0<15.0.1', True))
        self.assertNotIn('cve_matches', e)

    def test_the_old_schema_cpe_and_a_vulnerability_without_a_source(self):
        e = _by_vuln(_twin('xml'))['CVE-2022-42889'].scanner_evidence
        self.assertIsNone(e['vuln_source'], 'no source attribute: unknown, never assumed NVD')
        self.assertEqual((e['matched'], e['matched_known']), ([], False))
        self.assertEqual(e['dependency_cpes'][0]['cpe'], 'cpe:/a:apache:commons_text:1.9')
        self.assertEqual(e['dependency_cpes'][0]['product'], 'commons_text')


class OrderAndCapsTestCase(unittest.TestCase):

    def test_order_in_the_report_does_not_matter(self):
        raw = json.loads(_report(os.path.join(TWINS, 'synthetic-cpe-evidence.json')))
        shuffled = copy.deepcopy(raw)
        rng = random.Random(2026)
        for dep in shuffled['dependencies']:
            for key in ('vulnerabilityIds', 'packages'):
                if key in dep:
                    rng.shuffle(dep[key])
            for vuln in dep['vulnerabilities']:
                rng.shuffle(vuln['vulnerableSoftware'])
                rng.shuffle(vuln['references'])
        for left, right in zip(_parse(raw), _parse(shuffled)):
            with self.subTest(finding=left.title):
                self.assertEqual(left.scanner_evidence, right.scanner_evidence)

    def test_every_list_is_capped(self):
        software = ([{'id': f'cpe:2.3:a:v{i:03d}:p{i:03d}:*:*:*:*:*:*:*:*', 'versionEndExcluding': '2.0'}
                     for i in range(260)]
                    + [{'id': f'cpe:2.3:a:m{i}:p:*:*:*:*:*:*:*:*', 'vulnerabilityIdMatched': 'true'} for i in range(5)])
        report = _dependency(
            [_vuln(software=software)],
            vulnerabilityIds=[{'id': f'cpe:2.3:a:v{i:02d}:p:1.0:*:*:*:*:*:*:*', 'confidence': 'LOW'} for i in range(15)],
            packages=[{'id': f'pkg:maven/org.example/lib{i}@1.0', 'confidence': 'HIGH'} for i in range(8)],
            # The jar is the first package's: another jar name would be renamed after the jar (ADV-28-F1).
            fileName='lib0-1.0.jar', filePath='/app/lib0-1.0.jar')
        finding = _parse(report)[0]
        self.assertEqual(finding.component_name, 'lib0', 'the identity is still the first package')
        e = finding.scanner_evidence
        self.assertEqual((len(e['dependency_cpes']), len(e['purls']), len(e['matched'])),
                         (dc.MAX_DEPENDENCY_CPES, dc.MAX_PURLS, dc.MAX_MATCHED))
        matches = e['cve_matches']
        self.assertEqual((len(matches['entries']), matches['truncated']), (dc.MAX_CVE_MATCHES, True))
        self.assertEqual((len(matches['products']), matches['product_count']), (dc.MAX_CVE_PRODUCTS, 265))


class ReadingRulesTestCase(unittest.TestCase):

    def test_a_flagged_entry_from_the_old_schema_reads_all_previous_versions_as_end_including(self):
        e = _parse(_dependency([_vuln(software=[{'id': 'cpe:/a:apache:commons_text:1.9', 'allPreviousVersion': 'true',
                                                 'vulnerabilityIdMatched': 'true'}])]))[0].scanner_evidence
        self.assertEqual(e['matched'][0]['versionEndIncluding'], '1.9')

    def test_no_flagged_entry_means_the_match_is_not_known(self):
        e = _parse(_dependency([_vuln(software=[{'id': 'cpe:2.3:a:v:p:*:*:*:*:*:*:*:*'}])]))[0].scanner_evidence
        self.assertEqual((e['matched'], e['matched_known']), ([], False))

    def test_the_source_is_upper_case_and_absent_is_unknown(self):
        for source, expected in (('OSSIndex', 'OSSINDEX'), ('nvd', 'NVD'), (None, None), ('  ', None)):
            with self.subTest(source=source):
                e = _parse(_dependency([_vuln(source=source)]))[0].scanner_evidence
                self.assertEqual(e['vuln_source'], expected)

    def test_a_reference_is_a_claim_only_through_its_component_parameters(self):
        refs = [{'source': 'OSSIndex', 'url': 'https://ossindex.sonatype.org/vulnerability/sonatype-2026-1'},
                {'source': 'MISC', 'url': 'https://x.test/?component-type=maven&component-name=org.example%2Flib'}]
        e = _parse(_dependency([_vuln(references=refs)]))[0].scanner_evidence
        self.assertNotIn('ossindex_claim', e)
        self.assertNotIn('ossindex_other', e)
        refs.append({'source': 'OSSIndex',
                     'url': 'https://ossindex.sonatype.org/v/x?component-type=maven&component-name=ORG.EXAMPLE%2FLIB'})
        e = _parse(_dependency([_vuln(references=refs)]))[0].scanner_evidence
        self.assertEqual(e['ossindex_claim']['name'], 'ORG.EXAMPLE/LIB')

    def test_without_a_package_url_no_claim_can_be_made(self):
        refs = [{'source': 'OSSINDEX', 'url': 'https://o.test/v?component-type=maven&component-name=org.example%2Flib'}]
        e = _parse(_dependency([_vuln(references=refs)], packages=[]))[0].scanner_evidence
        self.assertNotIn('ossindex_claim', e)
        self.assertEqual(e['ossindex_other'], [{'type': 'maven', 'name': 'org.example/lib'}])

    def test_pypi_claims_compare_by_the_pep_503_name(self):
        refs = [{'source': 'OSSINDEX', 'url': 'https://o.test/v?component-type=pypi&component-name=Py_Yaml'}]
        e = _parse(_dependency([_vuln(references=refs)],
                               packages=[{'id': 'pkg:pypi/py-yaml@1.0', 'confidence': 'HIGHEST'}]))[0].scanner_evidence
        self.assertEqual(e['ossindex_claim'], {'type': 'pypi', 'name': 'Py_Yaml'})

    def test_pypi_claims_ignore_extras(self):
        # Dependency-Check keeps a requirement's PEP 508 extras in the purl (`googleapis-common-protos[grpc]`,
        # production finding 239336). OSS Index names the project; the extras select optional dependencies and are
        # not part of its identity.
        refs = [{'source': 'OSSINDEX',
                 'url': 'https://o.test/v?component-type=pypi&component-name=googleapis-common-protos'}]
        e = _parse(_dependency([_vuln(references=refs)],
                               packages=[{'id': 'pkg:pypi/googleapis-common-protos%5Bgrpc%5D@1.56.4',
                                          'confidence': 'HIGHEST'}]))[0].scanner_evidence
        self.assertEqual(e['ossindex_claim'], {'type': 'pypi', 'name': 'googleapis-common-protos'})
        self.assertNotIn('ossindex_other', e)

    def test_broken_evidence_is_left_out_and_the_report_stays_as_complete_as_it_was(self):
        clean = _dependency([_vuln(software=[{'id': 'cpe:2.3:a:v:p:*:*:*:*:*:*:*:*', 'vulnerabilityIdMatched': 'true'}])],
                            sha1='0123456789abcdef0123456789abcdef01234567')
        broken = copy.deepcopy(clean)
        dep = broken['dependencies'][0]
        dep.update({'vulnerabilityIds': 'cpe:2.3:a:v:p:1:*:*:*:*:*:*:*', 'evidenceCollected': ['x'], 'sha1': 'not-hex',
                    'sha256': 42})
        dep['vulnerabilities'][0]['vulnerableSoftware'] = [{'software': 'x'}, 3, {'software': {'id': 'nonsense'}},
                                                           {'software': {'id': 'cpe:2.3:a:v:p:*:*:*:*:*:*:*:*',
                                                                         'vulnerabilityIdMatched': True}}]
        parser = dc.DependencyCheckParser()
        results = [parser.parse_report(io.BytesIO(json.dumps(r).encode()), 'dc.json') for r in (clean, broken)]
        self.assertEqual([r.scan_complete for r in results], [True, True])
        self.assertEqual(results[0].diagnostics, results[1].diagnostics)
        e = results[1].findings[0].scanner_evidence
        self.assertEqual((e['dependency_cpes'], e['repo_hints']), ([], []))
        self.assertNotIn('file_digests', e)
        self.assertEqual(len(e['matched']), 1)
        self.assertEqual(results[0].findings[0].unique_id_from_tool, results[1].findings[0].unique_id_from_tool)

    def test_an_evidence_reader_that_raises_never_fails_the_import(self):
        report = _dependency([_vuln()])
        with mock.patch.object(dc, 'finding_evidence', side_effect=RuntimeError('boom')):
            findings = _parse(report)
        self.assertEqual(len(findings), 1)
        self.assertIsNone(findings[0].scanner_evidence)


class RealReportsTestCase(unittest.TestCase):

    def _findings(self, name):
        return _parse(_report(os.path.join(REAL, name)), name)

    def test_every_real_xml_finding_carries_evidence(self):
        for name in ('real-defectdojo-multiple-vulnerabilities.xml', 'real-defectdojo-version-6-5-3.xml',
                     'real-jenkins-ten-vulnerabilities.xml'):
            with self.subTest(report=name):
                findings = self._findings(name)
                self.assertTrue(findings)
                self.assertTrue(all(f.scanner_evidence and f.scanner_evidence['v'] == 1 for f in findings))

    def test_version_6_5_3(self):
        e = self._findings('real-defectdojo-version-6-5-3.xml')[0].scanner_evidence
        self.assertEqual((e['vuln_source'], e['matched_known']), ('NVD', True))
        self.assertEqual(e['matched'][0]['versionEndExcluding'], '2.13.2')
        self.assertEqual((len(e['cve_matches']['entries']), e['cve_matches']['product_count']), (94, 43))
        self.assertEqual(set(e['file_digests']), {'sha1', 'sha256'})

    def test_jenkins_oss_index_claim(self):
        claims = [f.scanner_evidence.get('ossindex_claim') for f in self._findings('real-jenkins-ten-vulnerabilities.xml')]
        self.assertIn({'type': 'maven', 'name': 'org.apache.tika/tika-core'}, claims)

    def test_schema_1_3_digests_are_the_dependency_own(self):
        findings = self._findings('real-defectdojo-multiple-vulnerabilities.xml')
        dom4j = [f for f in findings if f.component_name == 'dom4j'][0]
        self.assertEqual(dom4j.scanner_evidence['file_digests'], {'sha1': 'a29f196740ab608199488c574f536529b5c21242'})
        self.assertIsNone(dom4j.scanner_evidence['vuln_source'])

    def test_xml_reports_now_name_their_description_provider(self):
        records = [f.cve_record for f in self._findings('real-jenkins-ten-vulnerabilities.xml') if f.cve_record]
        self.assertTrue(records)
        self.assertTrue(all(r.get('extra') == {'description_provider': 'nvd'} for r in records))


if __name__ == '__main__':
    unittest.main()
