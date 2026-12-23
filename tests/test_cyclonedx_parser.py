import io
import json
from services.parsers.cyclonedx import CycloneDXParser

SAMPLE_CYCLONEDX_WITH_VULNS = json.dumps({
    "bomFormat": "CycloneDX",
    "specVersion": "1.4",
    "components": [
        {
            "type": "library",
            "bom-ref": "pkg:npm/lodash@4.17.20",
            "name": "lodash",
            "version": "4.17.20",
            "purl": "pkg:npm/lodash@4.17.20"
        }
    ],
    "vulnerabilities": [
        {
            "id": "CVE-2021-23337",
            "description": "Command Injection in lodash",
            "recommendation": "Upgrade lodash to 4.17.21 or later",
            "ratings": [{"severity": "high"}],
            "affects": [{"ref": "pkg:npm/lodash@4.17.20"}]
        }
    ]
})

SAMPLE_CYCLONEDX_INVENTORY_ONLY = json.dumps({
    "bomFormat": "CycloneDX",
    "specVersion": "1.4",
    "components": [
        {"name": "express", "version": "4.18.2"}
    ]
})

SAMPLE_CYCLONEDX_MAVEN = json.dumps({
    "bomFormat": "CycloneDX",
    "specVersion": "1.4",
    "components": [
        {
            "type": "library",
            "bom-ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0",
            "group": "org.apache.logging.log4j",
            "name": "log4j-core",
            "version": "2.17.0",
            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0"
        }
    ],
    "vulnerabilities": [
        {
            "id": "CVE-2021-44228",
            "description": "Log4Shell RCE",
            "ratings": [{"severity": "critical"}],
            "affects": [{"ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0"}]
        }
    ]
})

def test_parse_cyclonedx_vulnerabilities():
    parser = CycloneDXParser()
    f_obj = io.BytesIO(SAMPLE_CYCLONEDX_WITH_VULNS.encode('utf-8'))
    findings = parser.parse(f_obj, "bom.json")

    assert len(findings) == 1
    f = findings[0]
    assert f.cve == "CVE-2021-23337"
    assert f.severity == "High"
    assert f.component_name == "lodash"
    assert f.component_version == "4.17.20"

def test_parse_cyclonedx_inventory_only():
    parser = CycloneDXParser()
    f_obj = io.BytesIO(SAMPLE_CYCLONEDX_INVENTORY_ONLY.encode('utf-8'))
    findings = parser.parse(f_obj, "bom.json")

    assert len(findings) == 0

def test_cyclonedx_sca_tag():
    """CycloneDX findings must include 'sca' tag."""
    parser = CycloneDXParser()
    f_obj = io.BytesIO(SAMPLE_CYCLONEDX_WITH_VULNS.encode('utf-8'))
    findings = parser.parse(f_obj, "bom.json")

    assert len(findings) == 1
    assert "sca" in findings[0].tags
    assert "cyclonedx" in findings[0].tags

def test_cyclonedx_npm_ecosystem():
    """CycloneDX parser extracts ecosystem='npm' from purl."""
    parser = CycloneDXParser()
    f_obj = io.BytesIO(SAMPLE_CYCLONEDX_WITH_VULNS.encode('utf-8'))
    findings = parser.parse(f_obj, "bom.json")

    assert findings[0].ecosystem == "npm"

def test_cyclonedx_maven_group_as_namespace():
    """CycloneDX parser prefers 'group' field for maven namespace over PURL namespace."""
    parser = CycloneDXParser()
    f_obj = io.BytesIO(SAMPLE_CYCLONEDX_MAVEN.encode('utf-8'))
    findings = parser.parse(f_obj, "bom.json")

    assert findings[0].ecosystem == "maven"
    assert findings[0].purl_namespace == "org.apache.logging.log4j"
    assert findings[0].component_name == "log4j-core"



# ---------------------------------------------------------------------------
# PARSE-12 follow-up: the tag says what a finding is about (the classifier, the dependency filter and No-Fix Auto-RA
# read it). A component whose PURL is an OS package manager's is `os-package`; every other finding stays `sca`.
# ---------------------------------------------------------------------------

def _bom(components, vulnerabilities):
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": components,
                       "vulnerabilities": vulnerabilities})


def _one_finding_bom(purl=None, ref="the-ref", name="pkg"):
    component = {"type": "library", "bom-ref": ref, "name": name, "version": "1.2.3"}
    if purl is not None:
        component["purl"] = purl
    return _bom([component], [{"id": "CVE-2024-0001", "ratings": [{"severity": "high"}],
                               "affects": [{"ref": ref}]}])


def _tags_of(sample):
    return [f.tags for f in CycloneDXParser().parse(io.BytesIO(sample.encode("utf-8")), "bom.json")]


OS_PURLS = (
    "pkg:deb/ubuntu/libc6@2.35-0ubuntu3.5?arch=amd64&distro=ubuntu-22.04",
    "pkg:deb/debian/tar@1.30%2Bdfsg-6?arch=amd64&distro=debian-10.12",
    "pkg:rpm/redhat/openssl-libs@1.1.1k-7.el8?arch=x86_64&distro=rhel-8.9",
    "pkg:apk/alpine/musl@1.2.3-r0?arch=x86_64&distro=alpine-3.17.0",
    "pkg:alpm/arch/glibc@2.38-1?arch=x86_64",
    "pkg:portage/sys-libs/glibc@2.38",
    "pkg:ebuild/sys-libs/glibc@2.38",
    "PKG:DEB/debian/tar@1.30",
    "pkg:deb/debian/tar",
)

LIBRARY_PURLS = (
    "pkg:npm/lodash@4.17.20",
    "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0",
    "pkg:pypi/requests@2.0",
    "pkg:golang/github.com/a/b@v1.0.0",
    "pkg:nuget/Newtonsoft.Json@12.0.1",
    "pkg:gem/rails@6.0.0",
    "pkg:cargo/serde@1.0.0",
    "pkg:composer/symfony/console@5.0.0",
    # A container image or an unspecific package is not an OS package manager's.
    "pkg:oci/ubuntu@sha256%3A6042500cf4b44023ea1894effe7890666b0c5c7871ed83a97c36c76ae560bb9b",
    "pkg:docker/library/ubuntu@22.04",
    "pkg:generic/openssl@3.0.0",
    # A type that only starts like an OS one.
    "pkg:debian/debian/tar@1.30",
    "pkg:rpmfusion/x/y@1",
    # Not a PURL at all.
    "deb/debian/tar@1.30",
    "not a purl",
    "",
)


def test_an_os_package_purl_is_tagged_os_package_not_sca():
    for purl in OS_PURLS:
        assert _tags_of(_one_finding_bom(purl)) == [["cyclonedx", "os-package"]], purl


def test_every_other_purl_and_no_purl_stays_sca():
    for purl in LIBRARY_PURLS + (None,):
        assert _tags_of(_one_finding_bom(purl)) == [["cyclonedx", "sca"]], purl


def test_the_os_package_tag_changes_no_identity_and_no_other_field():
    """`unique_id_from_tool`, the component, the ecosystem and the namespace are what they were (PARSE-10 lock): the
    tag is the only difference between an OS package finding and the `sca` one it was."""
    purl = "pkg:deb/ubuntu/libc6@2.35-0ubuntu3.5?arch=amd64&distro=ubuntu-22.04"
    bom = _bom([{"type": "library", "bom-ref": purl, "name": "libc6", "version": "2.35-0ubuntu3.5", "purl": purl}],
               [{"id": "CVE-2016-20013", "description": "d", "ratings": [{"severity": "low"}],
                 "affects": [{"ref": purl}]}])
    (finding,) = CycloneDXParser().parse(io.BytesIO(bom.encode("utf-8")), "bom.json")

    assert finding.unique_id_from_tool == "CVE-2016-20013|libc6@2.35-0ubuntu3.5"
    assert (finding.component_name, finding.component_version) == ("libc6", "2.35-0ubuntu3.5")
    assert (finding.ecosystem, finding.purl_namespace) == ("", "ubuntu")
    assert finding.cve == "CVE-2016-20013"
    assert finding.tags == ["cyclonedx", "os-package"]


def test_a_ref_that_names_no_component_is_read_as_the_purl_it_is():
    """A vulnerability may name a package the BOM's `components` do not hold (one of DefectDojo's Ubuntu sample's ten
    does, `pkg:deb/debian/tar@...`). Producers write the PURL as the `bom-ref`, so it is read from the ref."""
    def bom(ref):
        return _bom([], [{"id": "CVE-2024-0002", "ratings": [{"severity": "high"}], "affects": [{"ref": ref}]}])

    assert _tags_of(bom("pkg:deb/debian/tar@1.30%2Bdfsg-6?arch=amd64&distro=debian-10.12")) == \
        [["cyclonedx", "os-package"]]
    assert _tags_of(bom("pkg:npm/lodash@4.17.20")) == [["cyclonedx", "sca"]]
    for ref in ("nowhere", "0f4f0c6e-6ef5-4d35-9f5c-7c3b8d6d3d3c", ""):
        assert _tags_of(bom(ref)) == [["cyclonedx", "sca"]], ref


def test_a_vulnerability_with_no_affected_component_is_a_library_finding_as_ever():
    sample = _bom([], [{"id": "CVE-2024-0003", "ratings": [{"severity": "high"}]}])
    assert _tags_of(sample) == [["cyclonedx", "sca"]]


def test_the_components_own_purl_wins_over_a_ref_that_looks_like_another():
    deb_looking = "pkg:deb/debian/tar@1.30"
    sample = _one_finding_bom("pkg:maven/org.example/tar@1.30", ref=deb_looking)
    assert _tags_of(sample) == [["cyclonedx", "sca"]]
    # and the other way round: a ref that is not a PURL does not hide the component's OS purl
    assert _tags_of(_one_finding_bom("pkg:deb/debian/tar@1.30", ref="the-ref")) == [["cyclonedx", "os-package"]]


def test_one_vulnerability_in_a_library_and_an_os_package_is_one_finding_of_each_kind():
    components = [
        {"type": "library", "bom-ref": "lib", "name": "zlib-wrapper", "version": "1.0",
         "purl": "pkg:pypi/zlib-wrapper@1.0"},
        {"type": "library", "bom-ref": "os", "name": "zlib1g", "version": "1:1.2.11", "purl": "pkg:deb/debian/zlib1g@1:1.2.11"},
    ]
    sample = _bom(components, [{"id": "CVE-2022-37434", "ratings": [{"severity": "critical"}],
                                "affects": [{"ref": "lib"}, {"ref": "os"}]}])
    assert _tags_of(sample) == [["cyclonedx", "sca"], ["cyclonedx", "os-package"]]


def test_the_cyclonedx_fixtures_tag_the_ubuntu_image_os_package_and_every_other_finding_sca():
    from tests import parser_fixtures as fx

    kinds = {}
    for name in fx.fixture_files("CycloneDX SBOM"):
        for finding in fx.parse_fixture("CycloneDX SBOM", name).findings:
            assert finding.tags[0] == "cyclonedx"
            kinds.setdefault(name, []).append(finding.tags[1])
    ubuntu = kinds.pop("real-defectdojo-issue-9277.json")
    assert ubuntu == ["os-package"] * 14
    # A library BOM (jake2's PyPI, log4j's Maven in both formats, the synthetic ones): every finding `sca`.
    assert set(kinds) >= {"real-defectdojo-jake2.json", "real-defectdojo-log4j.json", "real-defectdojo-log4j.xml"}
    assert all(set(tags) == {"sca"} for tags in kinds.values()), kinds


# ---------------------------------------------------------------------------
# PARSE-11: the same three samples as CycloneDX XML (1.4 to 1.7). The mapping is the JSON one; the XML of a sample
# gives the findings of its JSON twin above.
# ---------------------------------------------------------------------------

_NS = "http://cyclonedx.org/schema/bom/1.4"

SAMPLE_CYCLONEDX_XML_WITH_VULNS = f"""<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="{_NS}" version="1">
  <components>
    <component type="library" bom-ref="pkg:npm/lodash@4.17.20">
      <name>lodash</name>
      <version>4.17.20</version>
      <purl>pkg:npm/lodash@4.17.20</purl>
    </component>
  </components>
  <vulnerabilities>
    <vulnerability>
      <id>CVE-2021-23337</id>
      <ratings><rating><severity>high</severity></rating></ratings>
      <description>Command Injection in lodash</description>
      <recommendation>Upgrade lodash to 4.17.21 or later</recommendation>
      <affects><target><ref>pkg:npm/lodash@4.17.20</ref></target></affects>
    </vulnerability>
  </vulnerabilities>
</bom>"""

SAMPLE_CYCLONEDX_XML_INVENTORY_ONLY = f"""<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="{_NS}" version="1">
  <components>
    <component type="library"><name>express</name><version>4.18.2</version></component>
  </components>
</bom>"""

SAMPLE_CYCLONEDX_XML_MAVEN = f"""<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="{_NS}" version="1">
  <components>
    <component type="library" bom-ref="pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0">
      <group>org.apache.logging.log4j</group>
      <name>log4j-core</name>
      <version>2.17.0</version>
      <purl>pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0</purl>
    </component>
  </components>
  <vulnerabilities>
    <vulnerability>
      <id>CVE-2021-44228</id>
      <ratings><rating><severity>critical</severity></rating></ratings>
      <description>Log4Shell RCE</description>
      <affects><target><ref>pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0</ref></target></affects>
    </vulnerability>
  </vulnerabilities>
</bom>"""


def _xml_findings(sample):
    return CycloneDXParser().parse(io.BytesIO(sample.encode("utf-8")), "bom.xml")


def _json_findings(sample):
    return CycloneDXParser().parse(io.BytesIO(sample.encode("utf-8")), "bom.json")


def test_parse_cyclonedx_xml_vulnerabilities():
    findings = _xml_findings(SAMPLE_CYCLONEDX_XML_WITH_VULNS)

    assert len(findings) == 1
    f = findings[0]
    assert f.cve == "CVE-2021-23337"
    assert f.severity == "High"
    assert f.component_name == "lodash"
    assert f.component_version == "4.17.20"
    assert f.mitigation == "Upgrade lodash to 4.17.21 or later"


def test_parse_cyclonedx_xml_inventory_only():
    assert _xml_findings(SAMPLE_CYCLONEDX_XML_INVENTORY_ONLY) == []


def test_cyclonedx_xml_sca_tag_and_npm_ecosystem():
    f = _xml_findings(SAMPLE_CYCLONEDX_XML_WITH_VULNS)[0]

    assert f.tags == ["cyclonedx", "sca"]
    assert f.ecosystem == "npm"


def test_cyclonedx_xml_maven_group_as_namespace():
    f = _xml_findings(SAMPLE_CYCLONEDX_XML_MAVEN)[0]

    assert f.ecosystem == "maven"
    assert f.purl_namespace == "org.apache.logging.log4j"
    assert f.component_name == "log4j-core"


def test_cyclonedx_xml_is_the_findings_of_its_json_twin():
    for xml_sample, json_sample in ((SAMPLE_CYCLONEDX_XML_WITH_VULNS, SAMPLE_CYCLONEDX_WITH_VULNS),
                                    (SAMPLE_CYCLONEDX_XML_MAVEN, SAMPLE_CYCLONEDX_MAVEN),
                                    (SAMPLE_CYCLONEDX_XML_INVENTORY_ONLY, SAMPLE_CYCLONEDX_INVENTORY_ONLY)):
        assert _xml_findings(xml_sample) == _json_findings(json_sample)


SAMPLE_CYCLONEDX_OS_PACKAGE = json.dumps({
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "components": [
        {"type": "library", "bom-ref": "pkg:deb/ubuntu/libc6@2.35-0ubuntu3.5?arch=amd64&distro=ubuntu-22.04",
         "name": "libc6", "version": "2.35-0ubuntu3.5",
         "purl": "pkg:deb/ubuntu/libc6@2.35-0ubuntu3.5?arch=amd64&distro=ubuntu-22.04"}
    ],
    "vulnerabilities": [
        {"id": "CVE-2016-20013", "description": "sha256crypt in libc6", "ratings": [{"severity": "low"}],
         "affects": [{"ref": "pkg:deb/ubuntu/libc6@2.35-0ubuntu3.5?arch=amd64&distro=ubuntu-22.04"},
                     {"ref": "pkg:apk/alpine/musl@1.2.3-r0"}]}
    ]
})

SAMPLE_CYCLONEDX_XML_OS_PACKAGE = f"""<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="{_NS}" version="1">
  <components>
    <component type="library" bom-ref="pkg:deb/ubuntu/libc6@2.35-0ubuntu3.5?arch=amd64&amp;distro=ubuntu-22.04">
      <name>libc6</name>
      <version>2.35-0ubuntu3.5</version>
      <purl>pkg:deb/ubuntu/libc6@2.35-0ubuntu3.5?arch=amd64&amp;distro=ubuntu-22.04</purl>
    </component>
  </components>
  <vulnerabilities>
    <vulnerability>
      <id>CVE-2016-20013</id>
      <ratings><rating><severity>low</severity></rating></ratings>
      <description>sha256crypt in libc6</description>
      <affects>
        <target><ref>pkg:deb/ubuntu/libc6@2.35-0ubuntu3.5?arch=amd64&amp;distro=ubuntu-22.04</ref></target>
        <target><ref>pkg:apk/alpine/musl@1.2.3-r0</ref></target>
      </affects>
    </vulnerability>
  </vulnerabilities>
</bom>"""


def test_cyclonedx_xml_tags_an_os_package_as_its_json_twin_does():
    """The component's PURL and, for a ref that names no component (here an Alpine package), the ref itself."""
    from_xml, from_json = _xml_findings(SAMPLE_CYCLONEDX_XML_OS_PACKAGE), _json_findings(SAMPLE_CYCLONEDX_OS_PACKAGE)

    assert [f.tags for f in from_xml] == [["cyclonedx", "os-package"]] * 2
    assert from_xml == from_json


def test_describe_report_reads_the_xml_verdict_as_it_reads_the_json_one():
    parser = CycloneDXParser()

    def verdict(sample):
        valid, complete, _diagnostics, coverage = parser.describe_report(io.BytesIO(sample.encode("utf-8")), "bom")
        # RPT-01 part 1: the JSON reader also hands over `scan_meta` (evidence for the scan report; the XML reader does
        # not read it). The verdict and the counts are what must agree.
        return valid, complete, {key: value for key, value in coverage.items() if key != "scan_meta"}

    assert verdict(SAMPLE_CYCLONEDX_XML_WITH_VULNS) == verdict(SAMPLE_CYCLONEDX_WITH_VULNS) == (
        True, True, {"components": 1, "vulnerabilities": 1})
    assert verdict(SAMPLE_CYCLONEDX_XML_INVENTORY_ONLY) == verdict(SAMPLE_CYCLONEDX_INVENTORY_ONLY) == (
        True, None, {"components": 1, "vulnerabilities": 0})


def test_xml_that_is_not_a_cyclonedx_bom_is_refused():
    import pytest
    from services.parsers import ParseError

    parser = CycloneDXParser()
    for sample in ("<report/>", f'<bom xmlns="{_NS}"><components>', "<bom/>"):
        valid = parser.describe_report(io.BytesIO(sample.encode("utf-8")), "bom")[0]
        assert valid is False
        with pytest.raises(ParseError):
            parser.parse(io.BytesIO(sample.encode("utf-8")), "bom.xml")


def test_a_bom_without_a_vulnerabilities_array_is_marked_inventory_only_in_json_and_xml():
    """CIH-01: the structured marker a reader prints "inventory only" from; no reader matches the diagnostic text."""
    parser = CycloneDXParser()

    def marker(sample):
        coverage = parser.describe_report(io.BytesIO(sample.encode("utf-8")), "bom")[3]
        return (coverage.get("scan_meta") or {}).get("inventory_only")

    assert marker(SAMPLE_CYCLONEDX_INVENTORY_ONLY) is True
    assert marker(SAMPLE_CYCLONEDX_XML_INVENTORY_ONLY) is True
    assert marker(SAMPLE_CYCLONEDX_WITH_VULNS) is None
    assert marker(SAMPLE_CYCLONEDX_XML_WITH_VULNS) is None


# INV-06 part 1: the component inventory also carries OS packages, the distribution and JDK installations. Syft's
# real output (1.55.0, 2026-10-23) is in tests/fixtures/inv06/ (tests/test_inv_06_runtime_rows.py).

def _listed(sample):
    parser = CycloneDXParser()
    parser.parse(io.BytesIO(sample.encode("utf-8")), "bom.json")
    return parser.listed_components()


def test_a_cyclonedx_bom_lists_its_os_packages_under_the_distributions_key():
    listed = _listed(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": "bsdutils", "version": "1:2.41.3-3ubuntu2.2",
         "purl": "pkg:deb/ubuntu/bsdutils@2.41.3-3ubuntu2.2?arch=arm64&distro=ubuntu-26.04&epoch=1"},
        {"type": "library", "name": "musl", "version": "1.2.5-r1",
         "purl": "pkg:apk/alpine/musl@1.2.5-r1?arch=x86_64&distro=alpine-3.20.3"},
        {"type": "library", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"},
        {"type": "library", "name": "no-distro", "version": "1.0", "purl": "pkg:rpm/x@1.0"},
    ]}))
    assert set(listed) == {("ubuntu:26.04:lts", "", "bsdutils", "1:2.41.3-3ubuntu2.2"),
                           ("alpine:v3.20", "", "musl", "1.2.5-r1"),
                           ("npm", "", "left-pad", "1.3.0")}


def test_an_operating_system_component_is_the_os_row_and_a_jvm_component_the_jdk_row():
    repository = "https%3A%2F%2Fgithub.com%2Fadoptium%2Fjdk21u.git"
    listed = _listed(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "operating-system", "name": "amzn", "version": "2023"},
        {"type": "application", "name": "openjdk", "version": "21.0.12.1+1-LTS",
         "purl": f"pkg:generic/oracle/openjdk@21.0.12.1%2B1-LTS?repository_url={repository}"},
    ]}))
    assert set(listed) == {("os", "", "amazon", "2023"), ("jdk", "", "temurin", "21.0.12.1")}


def test_the_os_and_jvm_rows_change_no_finding():
    parser = CycloneDXParser()
    findings = parser.parse(io.BytesIO(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "operating-system", "name": "ubuntu", "version": "22.04"},
        {"type": "library", "name": "libc6", "version": "2.35-0ubuntu3.5", "bom-ref": "libc6",
         "purl": "pkg:deb/ubuntu/libc6@2.35-0ubuntu3.5?distro=ubuntu-22.04"}],
        "vulnerabilities": [{"id": "CVE-2024-1", "ratings": [{"severity": "high"}], "affects": [{"ref": "libc6"}]}]
    }).encode()), "bom.json")
    assert [(f.component_name, f.component_version, f.tags) for f in findings] == \
        [("libc6", "2.35-0ubuntu3.5", ["cyclonedx", "os-package"])]
    assert ("ubuntu:22.04:lts", "", "libc6", "2.35-0ubuntu3.5") in parser.listed_components()
