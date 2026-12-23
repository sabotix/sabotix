"""RPT-01 part 1: scan metadata. What a report says about the scan run (scanner version, rule packs, files and lines
of code, times, policy) is read by the parser into `coverage['scan_meta']` and stored, capped, in
`n_test_import.scan_metadata`.

Parsers are tested without a database on the committed fixtures and on the hand-written reports in
`tests/fixtures/synthetic_reports/` (see `tests/synthetic_reports.py`); the import is tested against PostgreSQL. Evidence only: no test here changes what a parser returns as
findings, status or identity (`tests/parser_identity_lock.py` stays as it is).
"""
import io
import json
import os
import sys
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services.parsers import scan_meta  # noqa: E402
from tests import synthetic_reports  # noqa: E402

FIXTURES = os.path.join(ROOT, 'tests', 'fixtures', 'parsers')


def _bytes(*parts):
    with open(os.path.join(*parts), 'rb') as handle:
        return handle.read()


def _meta(parser, payload, name='report'):
    """(verdict, scan_meta) of `describe_report`."""
    result = parser.describe_report(io.BytesIO(payload), name)
    return result, result[3].get('scan_meta')


def _json(document):
    return json.dumps(document).encode('utf-8')


class HelperTestCase(unittest.TestCase):

    def test_iso_utc_reads_zones_and_assumes_utc(self):
        self.assertEqual(scan_meta.iso_utc('2022-07-22T09:45:32+01:00'), '2022-07-22T08:45:32Z')
        self.assertEqual(scan_meta.iso_utc('2026-04-27T10:35:07.573230854Z'), '2026-04-27T10:35:07Z')
        self.assertEqual(scan_meta.iso_utc('2022-01-15T15:27:20'), '2022-01-15T15:27:20Z')
        self.assertIsNone(scan_meta.iso_utc('not a date'))
        self.assertIsNone(scan_meta.iso_utc(''))
        self.assertIsNone(scan_meta.iso_utc(None))

    def test_build_drops_the_empty_and_keeps_a_zero(self):
        self.assertIsNone(scan_meta.build(a=None, b='', c=[], d={}))
        self.assertEqual(scan_meta.build(loc=0, name='x', rulepacks=[], machine={'hostname': None}),
                         {'loc': 0, 'name': 'x'})

    def test_secrets_in_a_command_line_are_masked(self):
        masked = scan_meta.redact_arguments([
            '-Dcom.fortify.sca.ThreadCount=4', '-Dsca.db.password=hunter2', '--token', 'abc123', '-scan-policy',
            'devops', '-Dapi_key=zzz', '-b', 'build-1'])
        self.assertEqual(masked, ['-Dcom.fortify.sca.ThreadCount=4', '-Dsca.db.password=***', '--token', '***',
                                  '-scan-policy', 'devops', '-Dapi_key=***', '-b', 'build-1'])

    def test_credentials_outside_the_name_value_shape_are_masked(self):
        # Review 086 O1: URL userinfo, short and separate flags, secret-like property and environment names, headers.
        masked = scan_meta.redact_arguments([
            '--server', 'https://admin:hunter2@sonar.example/x', '-p', 'hunter-p', '-Dsonar.login=sqp_abc',
            '-Dsonar.token=sqp_tok', '--password', 'pw-sep', '--token', 'tok-sep', 'SONAR_TOKEN=env-tok', 'DB_PWD=pwd-v',
            'MYSQL_PASS=pass-v', '--header', 'Authorization: Bearer eyJhbGciOi.payload.sig', '-H', 'Bearer bear-v',
            'Basic', 'basic-v', 'https://deploy:p4ss/w0rd@git.example/org/repo', '-Dsonar.projectKey=app',
            '-Dsonar.host.url=https://sonar.example/x', '-b', 'build-1'])
        joined = ' '.join(masked)
        for secret in ('hunter2', 'hunter-p', 'sqp_abc', 'sqp_tok', 'pw-sep', 'tok-sep', 'env-tok', 'pwd-v', 'pass-v',
                       'eyJhbGciOi', 'bear-v', 'basic-v', 'p4ss', 'w0rd', 'admin', 'deploy'):
            self.assertNotIn(secret, joined)
        self.assertEqual(masked[:4], ['--server', 'https://***@sonar.example/x', '-p', '***'])
        self.assertIn('-Dsonar.login=***', masked)
        self.assertIn('Authorization: ***', masked)
        self.assertIn('https://***@git.example/org/repo', masked)
        for kept in ('-Dsonar.projectKey=app', '-Dsonar.host.url=https://sonar.example/x', '-b', 'build-1'):
            self.assertIn(kept, masked)

    def test_a_small_document_is_kept_and_a_missing_one_is_none(self):
        meta = {'tool_version': '1.0', 'loc': 5}
        self.assertEqual(scan_meta.cap(meta), meta)
        self.assertIsNone(scan_meta.cap(None))
        self.assertIsNone(scan_meta.cap({}))
        self.assertIsNone(scan_meta.cap('text'))

    def test_a_large_document_is_cut_to_the_limit_and_says_so(self):
        meta = {'tool_version': '1.0', 'loc': 5,
                'filtered_categories': [f'Category number {i} ' + 'x' * 80 for i in range(2000)],
                'command_line': [f'-arg{i}' for i in range(50)]}
        capped = scan_meta.cap(meta)
        self.assertLessEqual(len(json.dumps(capped).encode('utf-8')), scan_meta.MAX_BYTES)
        self.assertTrue(capped['truncated'])
        self.assertEqual(capped['tool_version'], '1.0')
        self.assertEqual(capped['loc'], 5)
        self.assertTrue(0 < len(capped['filtered_categories']) < 2000)
        self.assertNotIn('truncated', meta)    # the parser's own dict is not changed

    def test_a_runaway_scalar_still_ends_under_the_limit(self):
        capped = scan_meta.cap({'loc': 5, 'source_base_path': 'p' * (scan_meta.MAX_BYTES * 2)})
        self.assertLessEqual(len(json.dumps(capped).encode('utf-8')), scan_meta.MAX_BYTES)
        self.assertEqual(capped['loc'], 5)
        self.assertTrue(capped['truncated'])

    def test_a_failing_reader_is_none_not_an_error(self):
        def broken():
            raise ValueError('boom')
        self.assertIsNone(scan_meta.safe(broken))


class FortifyTestCase(unittest.TestCase):

    def setUp(self):
        from services.parsers.fortify import FortifyParser
        self.parser = FortifyParser()

    def test_a_real_fvdl_gives_engine_rule_packs_size_and_time(self):
        verdict, meta = _meta(self.parser, _bytes(FIXTURES, 'Fortify Scan', 'real-defectdojo-audit.fvdl'))
        self.assertEqual(verdict[:3], (True, True, []))
        self.assertEqual(meta['tool_version'], '23.1.1.0007')
        self.assertEqual(meta['ruleset_version'], '2023.4.0.0006')
        self.assertEqual(len(meta['rulepacks']), 8)
        first = meta['rulepacks'][0]
        self.assertEqual(set(first), {'name', 'version', 'id', 'sku'})
        self.assertEqual(first['name'], 'Fortify Secure Coding Rules, Community, Cloud')
        self.assertEqual(meta['files_scanned'], 58)
        self.assertEqual(meta['loc'], 2942)
        self.assertEqual(meta['scan_duration_s'], 215)
        self.assertEqual(meta['report_generated_at'], '2024-02-20T05:34:11Z')
        self.assertEqual(meta['build_label'], 'front_end_20240220_629_9_1361_6018341')
        self.assertEqual(meta['report_uuid'], '404dd009-bf42-404e-9aa0-2c18a9ffa842')
        self.assertEqual(meta['scan_filter'], 'fortify_filter.txt')
        self.assertIn('-scan', meta['command_line'])
        self.assertEqual(meta['machine']['platform'], 'Linux')
        self.assertIn('hostname', meta['machine'])
        # The verdict and the findings are what they were.
        self.assertEqual(verdict[3]['vulnerabilities'], 61)

    def test_the_machines_user_name_is_never_stored(self):
        for payload in (_bytes(FIXTURES, 'Fortify Scan', 'real-defectdojo-audit.fvdl'),
                        _bytes(FIXTURES, 'Fortify Scan', 'real-defectdojo-hello-world.fpr')):
            _verdict, meta = _meta(self.parser, payload)
            self.assertEqual(set(meta['machine']) - {'hostname', 'platform'}, set())
            self.assertNotIn('username', json.dumps(meta).lower())
            self.assertNotIn('"1000"', json.dumps(meta))      # the audit fixture's <Username>

    def test_a_synthetic_fpr_gives_policy_filtered_categories_and_warnings(self):
        """The same fields as a real scan's FPR, from a hand-written report wrapped into an FPR."""
        fpr = synthetic_reports.fortify_wrap(synthetic_reports.read('fortify-scan-metadata.fvdl'))
        verdict, meta = _meta(self.parser, fpr)
        self.assertEqual(verdict[:3], (True, True, []))
        self.assertEqual(meta['tool_version'], '26.1.0.0001')
        self.assertEqual(meta['ruleset_version'], '2026.1.0.0001')
        self.assertEqual(len(meta['rulepacks']), 3)
        self.assertEqual(meta['files_scanned'], 42)
        self.assertEqual(meta['loc'], 12345)
        self.assertEqual(meta['scan_duration_s'], 123)
        self.assertEqual(meta['report_generated_at'], '2026-03-10T10:15:30Z')     # WriteDate wins over CreatedTS
        self.assertEqual(meta['build_label'], 'demo-web')
        self.assertEqual(meta['scan_policy'], 'demo-policy')
        self.assertEqual(meta['filtered_categories'],
                         ['Example Category One', 'Example Category Two', 'Example Category Three'])
        self.assertIn('-quick', meta['command_line'])
        self.assertEqual(meta['warnings_count'], 1)
        self.assertTrue(meta['warnings'][0].startswith('245: '))
        self.assertEqual(meta['source_base_path'], '/work/demo-web')
        self.assertEqual(meta['machine'], {'hostname': 'build-host-01', 'platform': 'Linux'})
        self.assertNotIn('username', json.dumps(meta).lower())
        self.assertNotIn('builduser', json.dumps(meta))          # the machine's user name is never read
        self.assertEqual(verdict[3]['vulnerabilities'], 0)

    def test_the_policy_falls_back_to_the_fpr_filter_file_name(self):
        """No `-scan-policy` on the command line: the policy file inside the archive names it."""
        fvdl = _bytes(FIXTURES, 'Fortify Scan', 'real-defectdojo-audit.fvdl')
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w') as archive:
            archive.writestr('audit.fvdl', fvdl)
            archive.writestr('filters/scan-policy-security.txt', '# policy')
        _verdict, meta = _meta(self.parser, buffer.getvalue())
        self.assertEqual(meta['scan_policy'], 'security')

    def test_a_shell_fvdl_has_no_metadata_and_is_still_incomplete(self):
        shell = (b'<?xml version="1.0"?><FVDL xmlns="xmlns://www.fortifysoftware.com/schema/fvdl" version="1.12">'
                 b'<UUID>x</UUID></FVDL>')
        verdict, meta = _meta(self.parser, shell)
        self.assertEqual(verdict[:2], (True, None))
        self.assertIsNone(meta)
        self.assertNotIn('scan_meta', verdict[3])

    def test_a_refused_report_has_no_metadata(self):
        verdict, meta = _meta(self.parser, b'<notfvdl/>')
        self.assertIs(verdict[0], False)
        self.assertIsNone(meta)

    def test_the_findings_do_not_depend_on_the_metadata(self):
        payload = _bytes(FIXTURES, 'Fortify Scan', 'real-defectdojo-audit.fvdl')
        self.assertEqual(len(self.parser.parse(io.BytesIO(payload), 'a.fvdl')), 61)


class OtherParsersTestCase(unittest.TestCase):

    def test_semgrep_json_gives_version_and_scanned_path_count(self):
        from services.parsers.semgrep_json import SemgrepJsonParser
        _verdict, meta = _meta(SemgrepJsonParser(),
                               _bytes(FIXTURES, 'Semgrep JSON Report', 'run-semgrep-1.95.0-disable-nosem.json'))
        self.assertEqual(meta['tool_version'], '1.95.0')
        self.assertEqual(meta['paths_scanned'], 1)

    def test_semgrep_json_without_a_version_still_reports_the_rest(self):
        from services.parsers.semgrep_json import SemgrepJsonParser
        verdict, meta = _meta(SemgrepJsonParser(),
                              _bytes(FIXTURES, 'Semgrep JSON Report', 'real-defectdojo-many-vulns.json'))
        self.assertTrue(verdict[0])
        self.assertTrue(meta is None or 'tool_version' not in meta)

    def _semgrep_meta(self, **extra):
        from services.parsers.semgrep_json import SemgrepJsonParser
        report = {'version': '1.95.0', 'results': [], 'paths': {'scanned': ['a.py']}}
        report.update(extra)
        verdict, meta = _meta(SemgrepJsonParser(), _json(report))
        self.assertEqual(verdict[:2], (True, True))
        return meta

    def test_semgrep_clean_scan_has_zero_warnings(self):
        meta = self._semgrep_meta(errors=[])
        self.assertEqual(meta['warnings_count'], 0)
        self.assertNotIn('warnings', meta)

    def test_semgrep_without_an_errors_list_has_no_count(self):
        self.assertNotIn('warnings_count', self._semgrep_meta())
        self.assertNotIn('warnings_count', self._semgrep_meta(errors=None))

    def test_semgrep_warnings_are_counted_and_listed(self):
        meta = self._semgrep_meta(errors=[{'level': 'warn', 'message': 'Syntax error'}])
        self.assertEqual(meta['warnings_count'], 1)
        self.assertEqual(meta['warnings'], ['warn: Syntax error'])

    def test_sarif_gives_driver_version_times_and_duration(self):
        from services.parsers.sarif import SARIFParser
        report = {'version': '2.1.0', 'runs': [{
            'tool': {'driver': {'name': 'Semgrep OSS', 'semanticVersion': '1.95.0', 'version': 'ignored'}},
            'results': [],
            'automationDetails': {'id': 'ci/42'},
            'invocations': [
                {'executionSuccessful': True, 'startTimeUtc': '2026-09-01T10:00:00Z',
                 'endTimeUtc': '2026-09-01T10:02:30Z'},
                {'executionSuccessful': True, 'startTimeUtc': '2026-09-01T10:01:00Z',
                 'endTimeUtc': '2026-09-01T10:04:00.5Z'}]}]}
        verdict, meta = _meta(SARIFParser(), _json(report))
        self.assertEqual(verdict[:2], (True, True))
        self.assertEqual(verdict[3]['tool_name'], 'Semgrep')       # what was already there is unchanged
        self.assertEqual(meta, {'tool_version': '1.95.0', 'scan_started_at': '2026-09-01T10:00:00Z',
                                'scan_finished_at': '2026-09-01T10:04:00Z', 'scan_duration_s': 240,
                                'automation_id': 'ci/42'})

    def test_sarif_with_no_such_fields_has_no_metadata(self):
        from services.parsers.sarif import SARIFParser
        verdict, meta = _meta(SARIFParser(), _bytes(FIXTURES, 'SARIF', 'findings.sarif'))
        self.assertTrue(verdict[0])
        self.assertIsNone(meta)

    def test_a_real_sarif_gives_the_driver_version(self):
        from services.parsers.sarif import SARIFParser
        _verdict, meta = _meta(SARIFParser(), _bytes(FIXTURES, 'SARIF', 'real-defectdojo-spotbugs.sarif'))
        self.assertEqual(meta['tool_version'], '4.4.0')
        _verdict, meta = _meta(SARIFParser(), _bytes(FIXTURES, 'SARIF', 'real-defectdojo-codeql-output.sarif'))
        self.assertEqual(meta['tool_version'], '2.5.4')

    def test_a_malformed_invocation_time_is_left_out(self):
        from services.parsers.sarif import SARIFParser
        report = {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'T', 'version': '1'}}, 'results': [],
                                                'invocations': [{'executionSuccessful': True,
                                                                 'startTimeUtc': 'yesterday'}]}]}
        _verdict, meta = _meta(SARIFParser(), _json(report))
        self.assertEqual(meta, {'tool_version': '1'})

    def test_dependency_check_json_gives_engine_data_age_and_date(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        verdict, meta = _meta(DependencyCheckParser(), synthetic_reports.read('dependency-check-report.json'))
        self.assertTrue(verdict[0])
        self.assertEqual(meta['tool_version'], '12.2.0')
        self.assertEqual(meta['project_name'], 'demo-service')
        self.assertEqual(meta['report_generated_at'], '2026-03-15T00:05:39Z')
        self.assertEqual(meta['data_sources'][0], {'name': 'NVD API Last Checked',
                                                   'timestamp': '2026-03-14T22:53:42Z'})

    def test_dependency_check_xml_gives_the_same_fields(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        _verdict, meta = _meta(DependencyCheckParser(),
                               _bytes(FIXTURES, 'Dependency Check Scan', 'real-jenkins-ten-vulnerabilities.xml'))
        self.assertEqual(meta['tool_version'], '7.1.1')
        self.assertEqual(meta['project_name'], 'example')
        self.assertEqual(meta['report_generated_at'], '2022-07-26T11:38:46Z')
        self.assertEqual([s['name'] for s in meta['data_sources']],
                         ['NVD CVE Checked', 'NVD CVE Modified', 'VersionCheckOn'])
        self.assertEqual(meta['data_sources'][0]['timestamp'], '2022-07-26T12:57:33Z')

    def test_dependency_check_with_only_an_engine_version(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        _verdict, meta = _meta(DependencyCheckParser(), _bytes(FIXTURES, 'Dependency Check Scan', 'findings.json'))
        self.assertEqual(meta, {'tool_version': '12.1.0', 'project_name': 'demo-app'})

    def test_cyclonedx_json_gives_generator_time_and_spec(self):
        from services.parsers.cyclonedx import CycloneDXParser
        _verdict, meta = _meta(CycloneDXParser(),
                               _bytes(FIXTURES, 'CycloneDX SBOM', 'real-defectdojo-log4j.json'))
        self.assertEqual(meta, {'tool_version': '0.41.0', 'generator': 'grype',
                                'report_generated_at': '2022-07-22T08:45:32Z', 'format_version': '1.4'})

    def test_cyclonedx_15_tools_object_form(self):
        from services.parsers.cyclonedx import CycloneDXParser
        bom = {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'vulnerabilities': [],
               'metadata': {'timestamp': '2026-09-02T03:04:05Z',
                            'tools': {'components': [{'type': 'application', 'name': 'trivy', 'version': '0.60.0'}]}}}
        verdict, meta = _meta(CycloneDXParser(), _json(bom))
        self.assertEqual(verdict[:2], (True, True))
        self.assertEqual(meta['generator'], 'trivy')
        self.assertEqual(meta['tool_version'], '0.60.0')

    def test_a_cyclonedx_xml_bom_gives_the_same_metadata_as_its_json_twin(self):
        from services.parsers.cyclonedx import CycloneDXParser
        xml = (b'<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">'
               b'<metadata><timestamp>2026-09-02T03:04:05Z</timestamp><tools><components><component type="application">'
               b'<name>trivy</name><version>0.60.0</version></component></components></tools></metadata>'
               b'<components><component type="library"><name>a</name><version>1</version></component></components>'
               b'<vulnerabilities/></bom>')
        bom = {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
               'metadata': {'timestamp': '2026-09-02T03:04:05Z',
                            'tools': {'components': [{'type': 'application', 'name': 'trivy', 'version': '0.60.0'}]}},
               'components': [{'type': 'library', 'name': 'a', 'version': '1'}], 'vulnerabilities': []}
        xml_verdict, xml_meta = _meta(CycloneDXParser(), xml)
        json_verdict, json_meta = _meta(CycloneDXParser(), _json(bom))
        self.assertEqual(xml_meta, json_meta)
        self.assertEqual(xml_meta, {'tool_version': '0.60.0', 'generator': 'trivy',
                                    'report_generated_at': '2026-09-02T03:04:05Z', 'format_version': '1.5'})
        self.assertEqual(xml_verdict[:3], json_verdict[:3])

    def test_a_cyclonedx_14_xml_tool_list_and_a_bom_without_metadata(self):
        from services.parsers.cyclonedx import CycloneDXParser
        old = (b'<bom xmlns="http://cyclonedx.org/schema/bom/1.4"><metadata><tools><tool><vendor>anchore</vendor>'
               b'<name>grype</name><version>0.41.0</version></tool></tools></metadata><components/>'
               b'<vulnerabilities/></bom>')
        _verdict, meta = _meta(CycloneDXParser(), old)
        self.assertEqual(meta, {'tool_version': '0.41.0', 'generator': 'grype', 'format_version': '1.4'})
        # Nothing about its making: the spec version alone is the format, not the run, so nothing is recorded.
        bare = b'<bom xmlns="http://cyclonedx.org/schema/bom/1.6"><components/><vulnerabilities/></bom>'
        verdict, meta = _meta(CycloneDXParser(), bare)
        self.assertIsNone(meta)
        self.assertEqual(verdict[3], {'components': 0, 'vulnerabilities': 0})

    def test_trivy_gives_created_at_schema_artifact_and_os(self):
        from services.parsers.trivy import TrivyParser
        verdict, meta = _meta(TrivyParser(), synthetic_reports.read('trivy-container-report.json'))
        self.assertTrue(verdict[0])
        self.assertEqual(meta['report_generated_at'], '2026-03-14T09:30:00Z')
        self.assertEqual(meta['format_version'], '2')
        self.assertEqual(meta['artifact_type'], 'container_image')
        self.assertEqual(meta['artifact_name'], 'registry.example.test/demo/orders-api:1a2b3c4d')
        self.assertEqual(meta['os'], 'amazon 2023.11.20260101 (Amazon Linux)')
        self.assertNotIn('tool_version', meta)         # Trivy writes none into its JSON

    def test_a_trivy_report_without_created_at_has_no_time(self):
        from services.parsers.trivy import TrivyParser
        report = {'SchemaVersion': 2, 'ArtifactName': 'example:1', 'Results': []}
        verdict, meta = _meta(TrivyParser(), _json(report))
        self.assertTrue(verdict[0])
        self.assertEqual(meta, {'format_version': '2', 'artifact_name': 'example:1'})

    def test_zap_gives_version_time_and_targets(self):
        from services.parsers.zap import ZAPParser
        verdict, meta = _meta(ZAPParser(), _bytes(FIXTURES, 'ZAP Scan', 'findings.xml'))
        self.assertEqual(verdict[:2], (True, True))
        self.assertEqual(meta['tool_version'], '2.15.0')
        self.assertEqual(meta['report_generated_at'], '2026-09-01T10:00:00Z')
        self.assertTrue(meta['targets'])
        self.assertEqual(verdict[3]['sites'], len(meta['targets']))

    def test_snyk_gives_each_projects_name_manager_and_org(self):
        from services.parsers.snyk import SnykParser
        _verdict, meta = _meta(SnykParser(), _bytes(FIXTURES, 'Snyk Scan', 'real-defectdojo-all-projects-many-vulns.json'))
        self.assertEqual(len(meta['projects']), 3)
        self.assertEqual(meta['projects'][0], {'name': 'com.test:version-collision', 'package_manager': 'maven',
                                               'org': 'myorg'})
        _verdict, meta = _meta(SnykParser(), _bytes(FIXTURES, 'Snyk Scan', 'real-defectdojo-single-project-many-vulns.json'))
        self.assertEqual(meta['projects'], [{'name': 'com.test:myframework', 'package_manager': 'maven',
                                             'org': 'myorg'}])

    def test_the_secret_scanners_record_no_run_metadata(self):
        """The formats carry none: nothing is invented, so the report says "not recorded"."""
        from services.parsers.secrets import GitleaksParser, TrufflehogParser
        gitleaks = _json([{'RuleID': 'aws', 'File': 'a.py', 'StartLine': 1, 'Secret': 'x', 'Fingerprint': 'f'}])
        verdict, meta = _meta(GitleaksParser(), gitleaks)
        self.assertTrue(verdict[0])
        self.assertIsNone(meta)
        trufflehog = b'{"DetectorName": "AWS", "SourceMetadata": {"Data": {}}, "Verified": false}\n'
        verdict, meta = _meta(TrufflehogParser(), trufflehog)
        self.assertTrue(verdict[0])
        self.assertIsNone(meta)

    def test_a_reader_that_fails_never_fails_the_report(self):
        from unittest.mock import patch
        from services.parsers.zap import ZAPParser
        with patch('services.parsers.zap._zap_scan_meta', side_effect=RuntimeError('boom')):
            verdict, meta = _meta(ZAPParser(), _bytes(FIXTURES, 'ZAP Scan', 'findings.xml'))
        self.assertEqual(verdict[:2], (True, True))
        self.assertIsNone(meta)

    def test_every_parsers_metadata_is_json_serialisable_and_within_the_limit(self):
        from services.parsers.fortify import FortifyParser
        from services.parsers.zap import ZAPParser
        for parser, payload in ((FortifyParser(), _bytes(FIXTURES, 'Fortify Scan', 'real-defectdojo-hello-world.fpr')),
                                (ZAPParser(), _bytes(FIXTURES, 'ZAP Scan', 'findings.xml'))):
            _verdict, meta = _meta(parser, payload)
            self.assertLessEqual(len(json.dumps(scan_meta.cap(meta)).encode('utf-8')), scan_meta.MAX_BYTES)


class ImportStoresTheMetadataTestCase(unittest.TestCase):
    """The real import path against PostgreSQL."""

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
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
        self.build = 0

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _import(self, scan_type, payload, filename, **extra):
        from services.import_service import ImportService
        self.build += 1
        common = dict(product_name='rpt01-product', project_name='rpt01-project', environment_name='dev',
                      scan_type=scan_type, service='web', branch_tag='main', build_id=str(self.build))
        common.update(extra)
        result = ImportService(self.db.session).import_scan(file_obj=io.BytesIO(payload), filename=filename, **common)
        self.db.session.commit()
        self.db.session.refresh(result)
        return result

    def test_a_fortify_import_stores_the_metadata(self):
        imported = self._import('Fortify Scan', _bytes(FIXTURES, 'Fortify Scan', 'real-defectdojo-audit.fvdl'),
                                'audit.fvdl')
        self.assertEqual(imported.status, 'ok')
        stored = imported.scan_metadata
        self.assertEqual(stored['tool_version'], '23.1.1.0007')
        self.assertEqual(len(stored['rulepacks']), 8)
        self.assertEqual(stored['loc'], 2942)
        self.assertEqual(stored['files_scanned'], 58)
        self.assertNotIn('truncated', stored)
        self.assertNotIn('username', json.dumps(stored).lower())
        # It is read back from the database, not from the object.
        from models.native import NativeTestImport
        self.db.session.expire_all()
        row = self.db.session.get(NativeTestImport, imported.id)
        self.assertEqual(row.scan_metadata['scan_duration_s'], 215)

    def test_an_import_whose_report_carries_none_stores_null(self):
        gitleaks = _json([{'RuleID': 'aws', 'File': 'a.py', 'StartLine': 1, 'Secret': 'x', 'Fingerprint': 'f',
                           'Description': 'AWS key', 'Match': 'AKIA...'}])
        imported = self._import('Gitleaks Scan', gitleaks, 'gitleaks.json')
        self.assertIsNone(imported.scan_metadata)

    def test_an_oversized_document_is_stored_cut_to_the_limit(self):
        from unittest.mock import patch
        from services.parsers.fortify import FortifyParser
        original = FortifyParser.describe_report

        def inflated(parser, file_obj, filename):
            valid, complete, notes, coverage = original(parser, file_obj, filename)
            coverage['scan_meta']['filtered_categories'] = [f'Category {i} ' + 'x' * 100 for i in range(3000)]
            return valid, complete, notes, coverage

        with patch.object(FortifyParser, 'describe_report', inflated):
            imported = self._import('Fortify Scan', _bytes(FIXTURES, 'Fortify Scan', 'real-defectdojo-audit.fvdl'),
                                    'audit.fvdl')
        stored = imported.scan_metadata
        self.assertTrue(stored['truncated'])
        self.assertLessEqual(len(json.dumps(stored).encode('utf-8')), scan_meta.MAX_BYTES)
        self.assertEqual(stored['tool_version'], '23.1.1.0007')

    def test_each_import_keeps_its_own_metadata(self):
        first = self._import('Fortify Scan', _bytes(FIXTURES, 'Fortify Scan', 'real-defectdojo-audit.fvdl'),
                             'audit.fvdl')
        second = self._import('Fortify Scan', _bytes(FIXTURES, 'Fortify Scan', 'real-defectdojo-hello-world.fpr'),
                              'hello.fpr', environment_name='prod')
        self.assertNotEqual(first.id, second.id)
        self.assertEqual(first.scan_metadata['tool_version'], '23.1.1.0007')
        self.assertEqual(second.scan_metadata['tool_version'], '24.2.0.0150')


if __name__ == '__main__':
    unittest.main()
