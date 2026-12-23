import io
import json
import pytest

from models import db
from services.parsers.osv import OSVParser
from services.parsers import get_parser
import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms


# ---------------------------------------------------------------------------
# Realistic OSV-Scanner JSON fixtures
# ---------------------------------------------------------------------------

OSV_VULNERABLE_JSON = {
    "results": [
        {
            "source": {
                "path": "package-lock.json",
                "type": "lockfile"
            },
            "packages": [
                {
                    "package": {
                        "name": "lodash",
                        "version": "4.17.20",
                        "ecosystem": "npm",
                        "purl": "pkg:npm/lodash@4.17.20"
                    },
                    "vulnerabilities": [
                        {
                            "id": "GHSA-35jh-r3h4-6jhm",
                            "aliases": [
                                "CVE-2021-23337"
                            ],
                            "summary": "Command Injection in lodash",
                            "details": "A vulnerability was found in lodash prior to 4.17.21 (CWE-78).",
                            "severity": [
                                {
                                    "type": "CVSS_V3",
                                    "score": "7.3"
                                }
                            ],
                            "database_specific": {
                                "severity": "HIGH",
                                "cwe_ids": ["CWE-78"]
                            },
                            "references": [
                                {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"}
                            ]
                        }
                    ]
                },
                {
                    "package": {
                        "name": "@angular/core",
                        "version": "11.0.0",
                        "ecosystem": "npm",
                        "purl": "pkg:npm/%40angular/core@11.0.0"
                    },
                    "vulnerabilities": [
                        {
                            "id": "CVE-2021-21277",
                            "aliases": [],
                            "summary": "Angular XSS vulnerability",
                            "details": "Cross-site scripting in Angular (CWE-79).",
                            "database_specific": {
                                "severity": "MEDIUM"
                            },
                            "references": [
                                "https://github.com/angular/angular/security/advisories/GHSA-1234"
                            ]
                        }
                    ]
                }
            ]
        }
    ]
}

OSV_CLEAN_JSON = {
    "results": [
        {
            "source": {
                "path": "yarn.lock",
                "type": "lockfile"
            },
            "packages": [
                {
                    "package": {
                        "name": "react",
                        "version": "18.2.0",
                        "ecosystem": "npm",
                        "purl": "pkg:npm/react@18.2.0"
                    },
                    "vulnerabilities": []
                }
            ]
        }
    ]
}

OSV_EMPTY_RESULTS_JSON = {
    "results": []
}


# ---------------------------------------------------------------------------
# Test OSVParser
# ---------------------------------------------------------------------------

class TestOSVParser:
    def test_osv_parser_describe_report_valid(self):
        parser = OSVParser()
        buf = io.BytesIO(json.dumps(OSV_VULNERABLE_JSON).encode('utf-8'))
        format_valid, scan_complete, diagnostics, coverage = parser.describe_report(buf, "osv.json")
        assert format_valid is True
        assert scan_complete is True
        assert diagnostics == []
        assert coverage['packages'] == 2
        assert coverage['vulnerabilities'] == 2

    def test_osv_parser_describe_report_clean(self):
        parser = OSVParser()
        buf = io.BytesIO(json.dumps(OSV_CLEAN_JSON).encode('utf-8'))
        format_valid, scan_complete, diagnostics, coverage = parser.describe_report(buf, "osv.json")
        assert format_valid is True
        assert scan_complete is True
        assert coverage['packages'] == 1
        assert coverage['vulnerabilities'] == 0

    def test_osv_parser_describe_report_empty_results(self):
        parser = OSVParser()
        buf = io.BytesIO(json.dumps(OSV_EMPTY_RESULTS_JSON).encode('utf-8'))
        format_valid, scan_complete, diagnostics, coverage = parser.describe_report(buf, "osv.json")
        assert format_valid is True
        assert scan_complete is True
        assert coverage['results'] == 0

    def test_osv_parser_describe_report_malformed(self):
        parser = OSVParser()
        # Non-JSON
        buf = io.BytesIO(b"not valid json")
        format_valid, scan_complete, diagnostics, coverage = parser.describe_report(buf, "bad.json")
        assert format_valid is False

        # Missing 'results'
        buf = io.BytesIO(json.dumps({"some_key": "some_value"}).encode('utf-8'))
        format_valid, scan_complete, diagnostics, coverage = parser.describe_report(buf, "bad.json")
        assert format_valid is False
        assert any('missing "results"' in d for d in diagnostics)

        # 'results' is not a list
        buf = io.BytesIO(json.dumps({"results": "invalid"}).encode('utf-8'))
        format_valid, scan_complete, diagnostics, coverage = parser.describe_report(buf, "bad.json")
        assert format_valid is False

    def test_osv_parser_parse_findings(self):
        parser = OSVParser()
        buf = io.BytesIO(json.dumps(OSV_VULNERABLE_JSON).encode('utf-8'))
        findings = parser.parse(buf, "osv.json")
        assert len(findings) == 2

        f1 = findings[0]
        assert f1.component_name == "lodash"
        assert f1.component_version == "4.17.20"
        assert f1.cve == "CVE-2021-23337"
        assert f1.unique_id_from_tool == "GHSA-35jh-r3h4-6jhm:lodash:4.17.20:package-lock.json"
        assert f1.severity == "High"
        # OWASP-06: the advisory's CWE stays on the CVE record (CVP-04), not the finding.
        assert f1.cwe == ""
        assert "CWE-78" in f1.cve_record["cwe_ids"]
        assert f1.ecosystem == "npm"
        assert "sca" in f1.tags
        assert "npm" in f1.tags
        assert f1.file_path == "package-lock.json"
        assert "https://nvd.nist.gov/vuln/detail/CVE-2021-23337" in f1.refs

        f2 = findings[1]
        assert f2.component_name == "@angular/core"
        assert f2.cve == "CVE-2021-21277"
        assert f2.unique_id_from_tool == "CVE-2021-21277:@angular/core:11.0.0:package-lock.json"
        assert f2.severity == "Medium"
        # OWASP-06: no CWE on the finding. This entry's id is itself a CVE, so it
        # names no advisory and writes no advisory:<id> record (CVP-04).
        assert f2.cwe == ""
        assert f2.cve_record is None

    def test_osv_composite_uid_distinct_packages_same_advisory(self):
        """MSR-05A: Two different packages with the same advisory must have distinct UIDs."""
        parser = OSVParser()
        data = {
            "results": [{
                "source": {"path": "package-lock.json"},
                "packages": [
                    {
                        "package": {"name": "foo", "version": "1.0.0"},
                        "vulnerabilities": [{"id": "GHSA-same-advisory"}]
                    },
                    {
                        "package": {"name": "bar", "version": "2.0.0"},
                        "vulnerabilities": [{"id": "GHSA-same-advisory"}]
                    }
                ]
            }]
        }
        buf = io.BytesIO(json.dumps(data).encode('utf-8'))
        findings = parser.parse(buf, "osv.json")
        assert len(findings) == 2
        assert findings[0].unique_id_from_tool != findings[1].unique_id_from_tool
        assert findings[0].unique_id_from_tool == "GHSA-same-advisory:foo:1.0.0:package-lock.json"
        assert findings[1].unique_id_from_tool == "GHSA-same-advisory:bar:2.0.0:package-lock.json"

    def test_osv_parser_describe_report_rejects_malformed_subrecords(self):
        """MSR-05B: Malformed sub-elements must be rejected, not treated as clean scans."""
        parser = OSVParser()
        # Non-dict in results
        buf1 = io.BytesIO(json.dumps({"results": [42]}).encode('utf-8'))
        valid1, complete1, diags1, _ = parser.describe_report(buf1, "bad.json")
        assert valid1 is False

        # Empty package dict
        buf2 = io.BytesIO(json.dumps({"results": [{"packages": [{}]}]}).encode('utf-8'))
        valid2, complete2, diags2, _ = parser.describe_report(buf2, "bad.json")
        assert valid2 is False

        # Package missing name
        buf3 = io.BytesIO(json.dumps({"results": [{"packages": [{"package": {}}]}]}).encode('utf-8'))
        valid3, complete3, diags3, _ = parser.describe_report(buf3, "bad.json")
        assert valid3 is False

    def test_osv_parser_registration(self):
        parser = get_parser("OSV Scan", db.session)
        assert isinstance(parser, OSVParser)

        parser2 = get_parser("OSV-Scanner", db.session)
        assert isinstance(parser2, OSVParser)


# ---------------------------------------------------------------------------
# Test Semgrep & OSV-Scanner runner adapter & argv
# ---------------------------------------------------------------------------

class TestSemgrepAndOSVAdapters:
    def test_scanners_are_supported(self):
        assert k8s.scanner_is_supported('Trivy') is True
        assert k8s.scanner_is_supported('Semgrep') is True
        assert k8s.scanner_is_supported('OSV-Scanner') is True
        assert k8s.scanner_is_supported('Syft') is True
        assert k8s.scanner_is_supported('UnknownScanner') is False

    def test_semgrep_argv_default_and_custom(self):
        # Default
        argv = k8s.scanner_argv('Semgrep', report_path='/reports/semgrep.sarif', scope_paths=[])
        assert 'scan' in argv
        assert '--sarif' in argv
        assert '--output' in argv
        assert '/reports/semgrep.sarif' in argv
        assert '--config' in argv
        # PROD-02-F2-4: the bundled open rules are the default; a Registry pack is not
        assert argv[argv.index('--config') + 1] == ms.SEMGREP_BUNDLED_RULES_PATH
        assert 'p/default' not in argv
        assert k8s.SOURCE_PATH in argv

        # Custom ruleset and excludes via settings (an installation that turned the Registry rules on)
        class MockSettings(ms.ManualScanSettings):
            def __init__(self):
                pass
            @property
            def semgrep_registry_enabled(self):
                return True
            @property
            def semgrep_ruleset(self):
                return 'p/default, org/security-rules\nr/secrets'
            @property
            def semgrep_exclude(self):
                return 'tests,vendor'
            @property
            def semgrep_exclude_rules(self):
                return 'python.django.security.django-no-csrf-token.django-no-csrf-token'

        mock_settings = MockSettings()
        argv_custom = k8s.scanner_argv(
            'Semgrep', report_path='/reports/semgrep.sarif',
            scope_paths=['src', 'app'], settings=mock_settings
        )
        assert argv_custom.count('--config') == 3
        assert 'p/default' in argv_custom
        assert 'org/security-rules' in argv_custom
        assert 'r/secrets' in argv_custom
        assert '--exclude' in argv_custom
        assert 'tests' in argv_custom
        assert 'vendor' in argv_custom
        assert '--exclude-rule' in argv_custom
        assert 'python.django.security.django-no-csrf-token.django-no-csrf-token' in argv_custom
        assert f'{k8s.SOURCE_PATH}/src' in argv_custom
        assert f'{k8s.SOURCE_PATH}/app' in argv_custom

    def test_semgrep_ruleset_catalog_exposes_focus_and_accepts_combinations(self):
        class Settings:
            semgrep_rulesets = ('p/default', 'org/secure-python')
            semgrep_registry_enabled = semgrep_registry_allowed = True        # PROD-02-F2-4

        options = ms.semgrep_ruleset_options(Settings())
        labels = {item['value']: item['focus'] for item in options}
        assert labels['p/default'] == 'General'
        assert labels['p/security-audit'] == 'Security'
        assert labels['p/owasp-top-ten'] == 'OWASP Top 10'
        assert labels['p/secrets'] == 'Secrets'
        assert labels['org/secure-python'] == 'Organization / custom'

        selected = ms.normalize_semgrep_rulesets(
            ['p/security-audit', 'p/secrets', 'p/security-audit'], Settings())
        assert selected == ('p/security-audit', 'p/secrets')

    def test_semgrep_ruleset_selection_rejects_empty_and_arbitrary_urls(self):
        class Settings:
            semgrep_rulesets = ('p/default',)
            semgrep_registry_enabled = semgrep_registry_allowed = True        # PROD-02-F2-4

        with pytest.raises(ms.ManualScanConflict, match='at least one'):
            ms.normalize_semgrep_rulesets([''], Settings())
        with pytest.raises(ms.ManualScanConflict, match='not allowed'):
            ms.normalize_semgrep_rulesets(
                ['https://attacker.example/rules.yml'], Settings())

    def test_config_snapshot_freezes_selected_semgrep_rulesets(self):
        class Settings:
            semgrep_rulesets = ('p/default',)
            service_tag = 'scan'
            job_timeout_minutes = 60
            max_attempts = 2
            namespace = 'scan-runner'
            semgrep_exclude = ''
            semgrep_exclude_rules = ''
            osv_offline = False
            trivy_offline = False
            trivy_db_repository = ''

            @staticmethod
            def image_for(_scanner):
                return 'semgrep/semgrep:1.95.0'

            @staticmethod
            def image_digest_for(_scanner):
                return ''

            @staticmethod
            def report_kinds_for(_scanner):
                return ('semgrep_report',)

        from services import manual_scan_scm_service as scm
        snapshot = scm.build_config_snapshot(
            Settings(), ['Semgrep'],
            semgrep_rulesets=('p/security-audit', 'p/secrets'))
        assert snapshot['semgrep_rulesets'] == ['p/security-audit', 'p/secrets']
        assert snapshot['semgrep_ruleset'] == 'p/security-audit,p/secrets'

    def test_osv_argv_online_and_offline(self):
        argv = k8s.scanner_argv('OSV-Scanner', report_path='/reports/osv.json', scope_paths=['frontend/package.json'])
        assert '--format' in argv
        assert 'json' in argv
        assert '--output' in argv
        assert '/reports/osv.json' in argv
        assert '-r' in argv
        assert f'{k8s.SOURCE_PATH}/frontend/package.json' in argv
        assert '--offline' not in argv

        class MockOfflineSettings(ms.ManualScanSettings):
            def __init__(self):
                pass
            @property
            def scanner_db_volume(self):      # AIR-06: offline = the database claim
                return 'pvc/scanner-db'

        argv_offline = k8s.scanner_argv('OSV-Scanner', report_path='/reports/osv.json', scope_paths=[], settings=MockOfflineSettings())
        assert '--offline' in argv_offline
        assert '-r' in argv_offline
        assert k8s.SOURCE_PATH in argv_offline

        class FrozenOnlineJob:
            config_snapshot = {'scanner_db_volume': ''}

        frozen = k8s.scanner_argv(
            'OSV-Scanner', report_path='/reports/osv.json', scope_paths=[],
            settings=MockOfflineSettings(), job=FrozenOnlineJob())
        assert '--offline' not in frozen

    def test_findings_exit_codes(self):
        assert k8s.SCANNER_FINDINGS_EXIT_CODES['Trivy'] == ()
        assert 1 in k8s.SCANNER_FINDINGS_EXIT_CODES['Semgrep']
        assert 1 in k8s.SCANNER_FINDINGS_EXIT_CODES['OSV-Scanner']

    def test_import_scan_type_mappings(self):
        assert ms.import_scan_type('Trivy') == 'Trivy Scan'
        assert ms.import_scan_type('Semgrep') == 'Semgrep SARIF'
        assert ms.import_scan_type('OSV-Scanner') == 'OSV Scan'
        assert ms.import_scan_type('Syft') == 'CycloneDX SBOM'

    def test_scanner_container_generation_distinct_names(self):
        class DummyTask:
            def __init__(self, id, scanner, scope_paths, expected_report_kinds):
                self.id = id
                self.scanner = scanner
                self.scope_paths = scope_paths
                self.expected_report_kinds = expected_report_kinds

        class DummyJob:
            attempt = 1

        t1 = DummyTask(1, 'Trivy', [], ['trivy_report'])
        t2 = DummyTask(2, 'Semgrep', [], ['semgrep_report'])
        t3 = DummyTask(3, 'OSV-Scanner', [], ['osv_report'])

        c1 = k8s.scanner_container(t1, DummyJob(), image='test:1')
        c2 = k8s.scanner_container(t2, DummyJob(), image='test:1')
        c3 = k8s.scanner_container(t3, DummyJob(), image='test:1')

        assert c1['name'] == 'scanner-trivy'
        assert c2['name'] == 'scanner-semgrep'
        assert c3['name'] == 'scanner-osv'
        assert '--scanner' in c1['args'] and 'Trivy' in c1['args']
        assert '--scanner' in c2['args'] and 'Semgrep' in c2['args']
        assert '--scanner' in c3['args'] and 'OSV-Scanner' in c3['args']

    def test_semgrep_argv_preserves_snapshot_ruleset(self):
        """MSR-05C: Settings change after enqueue must not change an existing job's ruleset."""
        class DummyJob:
            attempt = 1
            config_snapshot = {
                'semgrep_ruleset': 'r/pinned-snapshot-rules',
                'semgrep_exclude': 'build,dist',
                'semgrep_exclude_rules': 'org.reviewed.noise',
            }

        class CurrentSettings(ms.ManualScanSettings):
            def __init__(self):
                pass
            @property
            def semgrep_registry_enabled(self):
                return True                      # PROD-02-F2-4: the snapshot's r/ pack runs only with the switch on
            @property
            def semgrep_ruleset(self):
                return 'r/changed-later-rules'
            @property
            def semgrep_exclude(self):
                return 'other'

        argv = k8s.scanner_argv(
            'Semgrep', report_path='/reports/semgrep.sarif',
            scope_paths=['src'], settings=CurrentSettings(), job=DummyJob()
        )
        assert 'r/pinned-snapshot-rules' in argv
        assert 'r/changed-later-rules' not in argv
        assert 'build' in argv
        assert 'dist' in argv
        assert 'org.reviewed.noise' in argv
