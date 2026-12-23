"""INV-06 part 1: operating-system packages, the distribution and JDK installations in the component inventory.

Plan: internal plan INV-06. The four reports in `tests/fixtures/inv06/` are trimmed real
output of Trivy 0.68.2 (`trivy image --list-all-pkgs -f json`) and Syft 1.55.0 (`-o cyclonedx-json`) of
`amazoncorretto:21-al2023-headless` and `eclipse-temurin:21-jre`, taken 2026-10-23; the one vulnerability in
`trivy-corretto-al2023.json` is added by hand (that image has none today). No database, no network.
Written to be run with `vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_06_runtime_rows.py -q -n 2`.
"""
import io
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import runtime_components as rc  # noqa: E402
from services.advisory_ecosystems import (  # noqa: E402
    LANGUAGE_ECOSYSTEMS, inventory_ecosystem_ok, is_os_ecosystem, package_manager_of)
from services.parsers.cyclonedx import CycloneDXParser  # noqa: E402
from services.parsers.trivy import TrivyParser  # noqa: E402
from services.scan_component_service import rows_from  # noqa: E402

FIXTURES = ROOT / 'tests' / 'fixtures' / 'inv06'


def _read(name):
    return (FIXTURES / name).read_bytes()


def _parsed(parser_class, name):
    parser = parser_class()
    findings = parser.parse(io.BytesIO(_read(name)), name)
    return findings, parser.listed_components()


def _rows(parser_class, name):
    return rows_from(_parsed(parser_class, name)[1])


def _triples(rows, *, ecosystems=None):
    return {(r['ecosystem'], r['package'], r['version']) for r in rows
            if ecosystems is None or r['ecosystem'] in ecosystems}


def _os_and_runtime(rows):
    return {t for t in _triples(rows) if t[0] in ('jdk', 'os') or is_os_ecosystem(t[0])}


# -- the four real reports ---------------------------------------------------------------------------------------------

def test_trivy_corretto_al2023_lists_rpms_the_distribution_and_the_corretto_jdk():
    rows = _rows(TrivyParser, 'trivy-corretto-al2023.json')
    assert _triples(rows) == {
        ('amazon:2023', 'bash', '5.2.15-1.amzn2023.0.2'),
        ('amazon:2023', 'glibc', '2.34-231.amzn2023.0.5'),
        ('amazon:2023', 'gdbm-libs', '1:1.19-2.amzn2023.0.2'),
        ('amazon:2023', 'java-21-amazon-corretto-headless', '1:21.0.12+13-1.amzn2023.1'),
        ('amazon:2023', 'zlib', '1.2.11-33.amzn2023.0.6'),
        ('jdk', 'corretto', '21.0.12'),
        ('os', 'amazon', '2023'),
    }


def test_an_os_row_carries_the_version_text_of_its_finding():
    findings, listed = _parsed(TrivyParser, 'trivy-corretto-al2023.json')
    assert [(f.component_name, f.component_version) for f in findings] == [
        ('java-21-amazon-corretto-headless', '1:21.0.12+13-1.amzn2023.1')]
    assert ('amazon:2023', '', 'java-21-amazon-corretto-headless', '1:21.0.12+13-1.amzn2023.1') in listed
    findings, listed = _parsed(TrivyParser, 'trivy-temurin-ubuntu.json')
    assert findings
    for finding in findings:
        assert ('ubuntu:26.04:lts', '', finding.component_name, finding.component_version) in listed, finding.title


def test_trivy_temurin_ubuntu_lists_debs_with_their_epochs_and_the_go_packages():
    rows = _rows(TrivyParser, 'trivy-temurin-ubuntu.json')
    triples = _triples(rows)
    assert ('ubuntu:26.04:lts', 'zlib1g', '1:1.3.dfsg+really1.3.1-1ubuntu3.1') in triples
    assert ('ubuntu:26.04:lts', 'bsdutils', '1:2.41.3-3ubuntu2.2') in triples
    assert ('ubuntu:26.04:lts', 'dash', '0.5.12-12ubuntu3') in triples
    assert ('os', 'ubuntu', '26.04') in triples
    assert {t[0] for t in triples} == {'ubuntu:26.04:lts', 'os', 'go'}, 'Trivy sees no JDK package here'


def test_syft_corretto_al2023_gives_the_same_os_rows_as_trivy():
    syft = _rows(CycloneDXParser, 'syft-corretto-al2023.json')
    trivy = _rows(TrivyParser, 'trivy-corretto-al2023.json')
    assert _os_and_runtime(syft) == _os_and_runtime(trivy)
    assert ('jdk', 'corretto', '21.0.12') in _triples(syft)


def test_syft_temurin_ubuntu_gives_the_jvm_component_as_a_temurin_jdk_row():
    rows = _rows(CycloneDXParser, 'syft-temurin-ubuntu.json')
    triples = _triples(rows)
    assert ('jdk', 'temurin', '21.0.12.1') in triples
    assert ('os', 'ubuntu', '26.04') in triples
    assert ('maven', 'jrt-fs:jrt-fs', '21.0.12.1') in triples
    trivy = _os_and_runtime(_rows(TrivyParser, 'trivy-temurin-ubuntu.json'))
    syft_os = {t for t in _os_and_runtime(rows) if t[0] != 'jdk'}
    assert syft_os == trivy


def test_the_findings_of_the_four_reports_do_not_depend_on_the_new_rows():
    # The findings read nothing the inventory reads: same count and tags as the parsers always gave.
    findings, _ = _parsed(TrivyParser, 'trivy-temurin-ubuntu.json')
    assert findings and all('os-package' in f.tags and 'sca' not in f.tags for f in findings)
    assert {f.os_family for f in findings} == {'ubuntu'}
    assert _parsed(CycloneDXParser, 'syft-temurin-ubuntu.json')[0] == []


def test_syft_writes_no_syft_metadata_property_on_its_jvm_component():
    """The plan expected the vendor in `syft:metadata:*` (IMPLEMENTOR). Syft 1.55.0 writes none: the vendor comes from
    the Package URL's `repository_url` qualifier (what `rc.jdk_entry_from_jvm` reads)."""
    document = json.loads(_read('syft-temurin-ubuntu.json'))
    jvm = [c for c in document['components'] if (c.get('purl') or '').startswith('pkg:generic/')]
    assert len(jvm) == 1
    assert [p['name'] for p in jvm[0]['properties'] if p['name'].startswith('syft:metadata:')] == []
    assert 'repository_url=' in jvm[0]['purl']


# -- derivation of the JDK row from an OS package name ------------------------------------------------------------------

def test_known_jdk_package_names_give_their_vendor():
    cases = [
        ('java-21-amazon-corretto-headless', '1:21.0.12+13-1.amzn2023.1', ('corretto', '21.0.12')),
        ('java-21-amazon-corretto-devel', '1:21.0.12+13-1.amzn2023.1', ('corretto', '21.0.12')),
        ('java-17-amazon-corretto', '1:17.0.20.1-1.amzn2023', ('corretto', '17.0.20.1')),
        ('java-1.8.0-amazon-corretto', '1:1.8.0_432.b06-1.amzn2023', ('corretto', '8.0.432')),
        ('temurin-21-jdk', '21.0.4.0.0+7-0', ('temurin', '21.0.4')),
        ('temurin-17-jre', '17.0.12.0.0~7-1', ('temurin', '17.0.12')),
        ('ibm-semeru-open-21-jdk', '21.0.12.1-1', ('semeru', '21.0.12.1')),
        ('ibm-semeru-certified-17-jre', '17.0.20.1-1', ('semeru', '17.0.20.1')),
        ('jdk-21', '21.0.4-ga', ('oracle', '21.0.4')),
        ('zulu17-jdk', '17.0.12-1', ('zulu', '17.0.12')),
        ('java-17-openjdk-headless', '1:17.0.12.0.7-2.el9', ('openjdk', '17.0.12.0.7')),
        ('openjdk-21-jre-headless', '21.0.4+7-1ubuntu2', ('openjdk', '21.0.4')),
    ]
    for name, version, expected in cases:
        entry = rc.jdk_entry(name, version)
        assert entry is not None, name
        assert entry[:2] == ('jdk', '') and entry[2:] == expected, (name, entry)


def test_other_packages_are_no_jdk():
    for name in ('bash', 'java-21-amazon-corretto-extra', 'javapackages-filesystem', 'zulu-jdk', 'openjdk', 'jdk',
                 'temurin-21', ''):
        assert rc.jdk_entry(name, '1.0-1') is None, name
    assert rc.jdk_entry('temurin-21-jdk', 'not-a-version') is None


def test_jdk_versions_are_normalised_to_jep_223():
    cases = {
        '21.0.4+7': '21.0.4', '21.0.12.1+1-LTS': '21.0.12.1', '17': '17.0.0', '21.0.0': '21.0.0',
        '1.8.0_504': '8.0.504', '8u504': '8.0.504', '1.8.0_432.b06': '8.0.432', '21.0.4.0.0+7': '21.0.4',
        '11.0.32.1': '11.0.32.1', '17.0.12.0.7': '17.0.12.0.7', '25.0.4.1': '25.0.4.1',
    }
    for text, expected in cases.items():
        assert rc.jdk_version(text) == expected, text
    assert rc.jdk_version('') is None and rc.jdk_version(None) is None and rc.jdk_version('jdk') is None


# -- the Syft JVM component ----------------------------------------------------------------------------------------------

def test_the_jvm_vendor_is_read_from_the_repository_then_the_path_then_the_namespace():
    def entry(purl, path=''):
        return rc.jdk_entry_from_jvm(purl, path)

    base = 'pkg:generic/oracle/openjdk@21.0.12.1%2B1-LTS'
    assert entry(base + '?repository_url=https%3A%2F%2Fgithub.com%2Fadoptium%2Fjdk21u.git') == \
        ('jdk', '', 'temurin', '21.0.12.1')
    assert entry(base + '?repository_url=https%3A%2F%2Fgithub.com%2Fcorretto%2Fcorretto-21.git')[2] == 'corretto'
    assert entry(base + '?repository_url=https%3A%2F%2Fgithub.com%2Fibmruntimes%2Fopenj9-openjdk-jdk21.git')[2] == 'semeru'
    assert entry(base, '/usr/lib/jvm/java-21-amazon-corretto/release')[2] == 'corretto'
    assert entry(base, '/opt/java/openjdk/release')[2] == 'openjdk'
    assert entry('pkg:generic/azul/zulu@17.0.12')[2:] == ('zulu', '17.0.12')
    assert entry('pkg:generic/ibm/jdk@21.0.4')[2] == 'semeru'
    assert entry('pkg:generic/oracle/jdk@21.0.4')[2] == 'oracle'
    assert entry('pkg:generic/sun/jre@1.8.0_504')[2:] == ('oracle', '8.0.504')
    assert entry('pkg:generic/oracle/openjdk@21.0.4')[2] == 'openjdk'
    # Not the JVM catalogue's shape: no entry.
    assert entry('pkg:generic/acme/tool@1.0') is None
    assert entry('pkg:npm/left-pad@1.0.0') is None
    assert entry('pkg:generic/oracle/openjdk@unknown') is None
    assert entry(None) is None


# -- rows ----------------------------------------------------------------------------------------------------------------

def test_rows_from_keeps_one_row_for_the_derived_and_the_read_jdk_and_for_every_subpackage():
    rows = rows_from([
        ('amazon:2023', '', 'java-21-amazon-corretto-headless', '1:21.0.12+13-1.amzn2023.1'),
        ('amazon:2023', '', 'java-21-amazon-corretto-devel', '1:21.0.12+13-1.amzn2023.1'),
        ('jdk', '', 'corretto', '21.0.12'),
        ('jdk', '', 'temurin', '21.0.12.1'),
        ('os', '', 'amazon', '2023'),
        ('os', '', 'amazon', '2023'),
    ])
    assert [(r['ecosystem'], r['package'], r['version']) for r in rows] == [
        ('amazon:2023', 'java-21-amazon-corretto-headless', '1:21.0.12+13-1.amzn2023.1'),
        ('jdk', 'corretto', '21.0.12'),
        ('amazon:2023', 'java-21-amazon-corretto-devel', '1:21.0.12+13-1.amzn2023.1'),
        ('jdk', 'temurin', '21.0.12.1'),
        ('os', 'amazon', '2023'),
    ]


def test_rows_from_keeps_the_os_package_key_lower_case_and_the_name_as_written():
    rows = rows_from([('debian:12', '', 'LibC6', '2.36-9')])
    assert rows == [{'ecosystem': 'debian:12', 'package': 'libc6', 'name': 'LibC6', 'version': '2.36-9'}]


def test_rows_from_still_drops_what_no_inventory_carries():
    rows = rows_from([('foo', '', 'x', '1'), ('', '', 'y', '1'), ('jdk', '', 'corretto', ''), ('os', '', '', '1'),
                      ('debian:12', '', 'libc6', 'v' * 101), ('npm', '', 'left-pad', '1.0.0')])
    assert _triples(rows) == {('npm', 'left-pad', '1.0.0')}


def test_the_inventory_ecosystems():
    assert LANGUAGE_ECOSYSTEMS == _match_ecosystems()
    for value in ('npm', 'PyPI', 'jdk', 'os', 'amazon:2023', 'debian', 'alpine:v3.20', 'ubuntu:22.04:lts'):
        assert inventory_ecosystem_ok(value), value
    for value in ('', None, 'foo', 'hex', 'github actions'):
        assert not inventory_ecosystem_ok(value), value
    # `os` and `jdk` are not distributions: the ADV-23 advisory judge must not read them as OS packages.
    assert not is_os_ecosystem('os') and not is_os_ecosystem('jdk')


def _match_ecosystems():
    from services.inventory_match_common import MATCH_ECOSYSTEMS
    return MATCH_ECOSYSTEMS


def test_the_package_manager_of_an_os_key():
    from services.advisory_ecosystems import PACKAGE_MANAGER_OF, purl_type_of_os_ecosystem
    assert package_manager_of('amazon:2023') == 'rpm'
    assert package_manager_of('red hat:enterprise_linux:8') == 'rpm'
    assert package_manager_of('debian:12') == 'dpkg'
    assert package_manager_of('ubuntu:22.04:lts') == 'dpkg'
    assert package_manager_of('alpine:v3.20') == 'apk'
    assert package_manager_of('npm') is None and package_manager_of('') is None
    assert [purl_type_of_os_ecosystem(k) for k in ('amazon:2023', 'debian', 'alpine:v3.20', 'npm')] == \
        ['rpm', 'deb', 'apk', None]
    # Every key of the table is the first part of a key `os_ecosystem` can return.
    from services.advisory_ecosystems import OS_ECOSYSTEM_FAMILIES
    assert set(PACKAGE_MANAGER_OF) <= OS_ECOSYSTEM_FAMILIES


# -- versions and the distribution row ------------------------------------------------------------------------------------

def test_os_package_versions_are_epoch_version_release():
    assert rc.os_package_version(1, '21.0.12+13', '1.amzn2023.1') == '1:21.0.12+13-1.amzn2023.1'
    assert rc.os_package_version(None, '5.2.15', '1.amzn2023.0.2') == '5.2.15-1.amzn2023.0.2'
    assert rc.os_package_version(0, '3.153ubuntu1', None) == '3.153ubuntu1'
    assert rc.os_package_version('2', '1.0', '') == '2:1.0'
    assert rc.os_package_version(True, '1.0', '') == '1.0'
    assert rc.os_package_version(1, '', '1') == ''
    assert rc.os_package_version(None, None, None) == ''


def test_the_version_of_a_package_url_carries_its_epoch_qualifier():
    purl = 'pkg:rpm/amazon/java-21-amazon-corretto-headless@21.0.12%2B13-1.amzn2023.1?arch=x86_64&epoch=1'
    assert rc.os_package_version_from_purl(purl) == '1:21.0.12+13-1.amzn2023.1'
    assert rc.os_package_version_from_purl('pkg:apk/alpine/musl@1.2.5-r1?arch=x86_64') == '1.2.5-r1'
    assert rc.os_package_version_from_purl('pkg:apk/alpine/musl') == ''
    assert rc.os_package_version_from_purl(None) == ''


def test_the_distribution_row_is_one_row_for_trivy_and_syft_spellings():
    assert rc.os_entry('amazon', '2023.12.20261021 (Amazon Linux)') == rc.os_entry('amzn', '2023') == \
        ('os', '', 'amazon', '2023')
    assert rc.os_entry('debian', '12.4') == ('os', '', 'debian', '12')
    assert rc.os_entry('alpine', '3.19.1') == rc.os_entry('alpine', 'v3.19.1') == ('os', '', 'alpine', '3.19')
    assert rc.os_entry('ubuntu', '22.04') == ('os', '', 'ubuntu', '22.04')
    assert rc.os_entry('redhat', '8.9') == rc.os_entry('rhel', '8') == ('os', '', 'redhat', '8')
    assert rc.os_entry('amazon', None) is None and rc.os_entry(None, '12') is None
    assert rc.os_entry('debian', 'sid') is None


def test_trivy_reports_without_a_package_list_keep_no_os_inventory():
    report = {'SchemaVersion': 2, 'ArtifactName': 'x', 'ArtifactType': 'container_image',
              'Metadata': {'OS': {'Family': 'debian', 'Name': '12.4'}},
              'Results': [{'Target': 'x (debian 12.4)', 'Class': 'os-pkgs', 'Type': 'debian', 'Vulnerabilities': [
                  {'VulnerabilityID': 'CVE-2024-1', 'PkgName': 'libc6', 'InstalledVersion': '2.36-9',
                   'Severity': 'HIGH', 'Title': 't'}]}]}
    parser = TrivyParser()
    findings = parser.parse(io.BytesIO(json.dumps(report).encode()), 'trivy.json')
    assert len(findings) == 1 and parser.listed_components() is None
