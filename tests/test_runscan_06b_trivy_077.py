"""RUNSCAN-06b: scan-runner Trivy 0.74.0 -> 0.77.0 pin, runner checks, protected flags and JSON report compatibility.

Pure offline checks (no database, no network, no image build):
- scan-runner/Dockerfile pins TRIVY_VERSION=0.77.0 and the SHA-256 of trivy_0.77.0_Linux-64bit.tar.gz.
- scan-runner/README.md and scan-runner/notices/{THIRD_PARTY_NOTICES,WRITTEN_OFFER}.txt match the version pin.
- scan-runner/runner.py matches Trivy 0.77.0's `[pom]` warning line and reads `<cache>/db` and `<cache>/java-db`.
- services/scan_definition_service.py protects Trivy's `--trace-http` and `--cacert` flags.
- services/parsers/trivy.py reads a Trivy 0.77.0-shaped JSON report (including `Packages[].Digests` added in v0.77.0
  and `Trivy.Version`) cleanly with full component inventory and vulnerability findings.
"""
import importlib.util
import io
import json
import re
from pathlib import Path

import pytest

from services import scan_definition_service as sds
from services.parsers.trivy import TrivyParser

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_VERSION = '0.77.0'
EXPECTED_SHA256 = 'c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6'


def _load_runner():
    spec = importlib.util.spec_from_file_location('scan_runner_06b', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_dockerfile_pins_trivy_077_with_its_linux_amd64_digest():
    text = (ROOT / 'scan-runner' / 'Dockerfile').read_text(encoding='utf-8')
    assert re.search(rf'^ARG TRIVY_VERSION={re.escape(EXPECTED_VERSION)}$', text, re.M)
    assert re.search(rf'^ARG TRIVY_SHA256={EXPECTED_SHA256}$', text, re.M)
    assert 'TRIVY_VERSION=${TRIVY_VERSION}' in text


def test_readme_and_runner_notices_name_trivy_077():
    readme = (ROOT / 'scan-runner' / 'README.md').read_text(encoding='utf-8')
    assert f'Trivy {EXPECTED_VERSION}' in readme
    assert 'cosign verify-blob' in readme

    notices = (ROOT / 'scan-runner' / 'notices' / 'THIRD_PARTY_NOTICES.txt').read_text(encoding='utf-8')
    offer = (ROOT / 'scan-runner' / 'notices' / 'WRITTEN_OFFER.txt').read_text(encoding='utf-8')
    source = f'https://github.com/aquasecurity/trivy/archive/refs/tags/v{EXPECTED_VERSION}.tar.gz'
    for body in (notices, offer):
        assert f'Trivy {EXPECTED_VERSION}\n' in body
        assert source in body


def test_runner_matches_trivy_077_maven_warning_and_reads_cache_layout(tmp_path):
    runner = _load_runner()
    line = ('2026-12-10T10:00:00Z\tWARN\t[pom] Dependency version cannot be determined. '
            'Child dependencies will not be found.\tdetails="https://trivy.dev/docs/v0.77/guide/coverage/language/java/#empty-dependency-version"')
    assert runner.MAVEN_VERSION_WARNING.search(line)

    db_dir = tmp_path / 'db'
    java_db_dir = tmp_path / 'java-db'
    db_dir.mkdir()
    java_db_dir.mkdir()
    (db_dir / 'metadata.json').write_text(
        json.dumps({'Version': 2, 'UpdatedAt': '2026-12-10T06:00:00.123456Z'}), encoding='utf-8')
    (java_db_dir / 'metadata.json').write_text(
        json.dumps({'Version': 1, 'UpdatedAt': '2026-12-10T00:00:00.000000Z'}), encoding='utf-8')

    version = runner.scanner_db_version('Trivy', ['fs', '--cache-dir', str(tmp_path), '/workspace/src'], {})
    assert version == 'trivy-db 2 2026-12-10T06:00:00Z; java-db 1 2026-12-10T00:00:00Z'


@pytest.mark.parametrize('scanner', ('Trivy', 'Trivy Image'))
@pytest.mark.parametrize('tokens', (['--trace-http'], ['--cacert=/etc/ssl/certs/ca.pem']))
def test_new_dangerous_trivy_flags_are_protected_and_refused(scanner, tokens):
    assert tokens[0].split('=', 1)[0] in sds._TRIVY_PROTECTED
    with pytest.raises(sds.ScanDefinitionError):
        sds.assert_extra_args_allowed(scanner, tokens)


def test_trivy_parser_accepts_v077_report_with_sourced_digests():
    """Trivy v0.77.0 added `Packages[].Digests` (multiple sourced digests) alongside deprecated `Digest`."""
    report = {
        'SchemaVersion': 2,
        'Trivy': {'Version': EXPECTED_VERSION},
        'CreatedAt': '2026-12-10T10:00:00Z',
        'ArtifactName': '/workspace/src',
        'ArtifactType': 'filesystem',
        'Metadata': {},
        'Results': [
            {
                'Target': 'go.mod',
                'Class': 'lang-pkgs',
                'Type': 'gomod',
                'Packages': [
                    {
                        'ID': 'golang.org/x/net@v0.22.0+echo.1',
                        'Name': 'golang.org/x/net',
                        'Version': 'v0.22.0+echo.1',
                        'Identifier': {'PURL': 'pkg:golang/golang.org/x/net@v0.22.0%2Becho.1'},
                        'Digest': 'h1:abc123=',
                        'Digests': [{'Digest': 'h1:abc123=', 'Source': 'go-sum'}],
                    },
                ],
                'Vulnerabilities': [
                    {
                        'VulnerabilityID': 'CVE-2026-78661',
                        'PkgID': 'golang.org/x/net@v0.22.0+echo.1',
                        'PkgName': 'golang.org/x/net',
                        'PkgIdentifier': {'PURL': 'pkg:golang/golang.org/x/net@v0.22.0%2Becho.1'},
                        'InstalledVersion': 'v0.22.0+echo.1',
                        'FixedVersion': '0.62.0',
                        'Status': 'fixed',
                        'Severity': 'HIGH',
                        'Title': 'x/net/html quadratic complexity',
                        'Description': 'Sample vulnerability description.',
                        'PrimaryURL': 'https://avd.aquasec.com/nvd/cve-2026-78661',
                    },
                ],
            },
        ],
    }
    raw = json.dumps(report).encode('utf-8')
    parser = TrivyParser()
    format_valid, scan_complete, diagnostics, coverage = parser.describe_report(io.BytesIO(raw), 'trivy.json')
    assert format_valid is True
    assert scan_complete is True
    assert diagnostics == []
    assert coverage['results'] == 1

    findings = parser.parse(io.BytesIO(raw), 'trivy.json')
    assert len(findings) == 1
    assert findings[0].cve == 'CVE-2026-78661'
    assert findings[0].component_name == 'golang.org/x/net'
    assert findings[0].component_version == 'v0.22.0+echo.1'
    assert findings[0].severity == 'High'
    assert len(parser.listed_components() or ()) == 1
