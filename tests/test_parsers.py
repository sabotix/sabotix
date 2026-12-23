"""
Phase 1 — Parser unit tests.
No database or Flask app required; all parsers are pure Python.
"""
import io
import json
import sys
import os
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.parsers.base import ParsedFinding, parse_purl
from services.parsers.trivy import TrivyParser
from services.parsers.snyk import SnykParser
from services.parsers.sarif import SARIFParser
from services.parsers.zap import ZAPParser
from services.parsers.fortify import FortifyParser
from services.parsers.owasp_dep_check import DependencyCheckParser, extract_mitigation_from_description
from services.parsers import get_parser, ParseError


# ---------------------------------------------------------------------------
# Sample fixtures
# ---------------------------------------------------------------------------

TRIVY_JSON = {
    "Results": [
        {
            "Target": "package-lock.json",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2021-1234",
                    "PkgName": "lodash",
                    "InstalledVersion": "4.17.15",
                    "Severity": "HIGH",
                    "Description": "Prototype pollution in lodash",
                    "FixedVersion": "4.17.21",
                    "PrimaryURL": "https://nvd.nist.gov/vuln/detail/CVE-2021-1234",
                    "CVSS": {"nvd": {"V3Score": 7.5}},
                }
            ],
            "Misconfigurations": [
                {
                    "ID": "KSV001",
                    "Title": "Process running as root",
                    "Severity": "MEDIUM",
                    "Description": "Container process runs as root",
                    "Resolution": "Set runAsNonRoot=true",
                }
            ],
            "Secrets": [
                {
                    "Title": "AWS Access Key",
                    "RuleID": "aws-access-key-id",
                    "Severity": "CRITICAL",
                    "StartLine": 12,
                }
            ],
        }
    ]
}

SNYK_SINGLE = {
    "vulnerabilities": [
        {
            "id": "SNYK-JS-LODASH-1040724",
            "packageName": "lodash",
            "title": "Prototype Pollution",
            "severity": "high",
            "version": "4.17.15",
            "identifiers": {"CVE": ["CVE-2021-1234"]},
            "description": "Prototype pollution vulnerability",
            "fixedIn": ["4.17.21"],
            "references": [{"url": "https://snyk.io/vuln/SNYK-JS-LODASH-1040724"}],
            "cvssScore": 7.4,
        }
    ]
}

SNYK_MULTI = [SNYK_SINGLE, {"vulnerabilities": []}]

SARIF_JSON = {
    "runs": [
        {
            "tool": {
                "driver": {
                    "rules": [
                        {
                            "id": "S001",
                            "shortDescription": {"text": "SQL Injection"},
                            "fullDescription": {"text": "User input flows to SQL query"},
                            "helpUri": "https://cwe.mitre.org/data/definitions/89.html CWE-89",
                        }
                    ]
                }
            },
            "results": [
                {
                    "ruleId": "S001",
                    "level": "error",
                    "message": {"text": "SQL injection in login.py"},
                    "correlationGuid": "guid-abc-123",
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "src/login.py"},
                                "region": {"startLine": 42},
                            }
                        }
                    ],
                },
                {
                    "ruleId": "S001",
                    "level": "warning",
                    "message": {"text": "Potential injection"},
                    "locations": [],
                },
                {
                    "ruleId": "S001",
                    "level": "note",
                    "message": {"text": "Informational finding"},
                    "locations": [],
                },
            ],
        }
    ]
}

ZAP_XML = b"""<?xml version="1.0"?>
<OWASPZAPReport>
  <site name="https://example.com" host="example.com" port="443" ssl="true">
    <alerts>
      <alertitem>
        <alert>Cross Site Scripting (Reflected)</alert>
        <riskdesc>High (Medium)</riskdesc>
        <desc>XSS vulnerability found</desc>
        <solution>Sanitize user input</solution>
        <reference>https://owasp.org/xss</reference>
        <cweid>79</cweid>
        <instances>
          <instance>
            <uri>https://example.com/search?q=test</uri>
            <method>GET</method>
            <param>q</param>
          </instance>
          <instance>
            <uri>https://example.com/name?v=x</uri>
            <method>GET</method>
            <param>v</param>
          </instance>
        </instances>
      </alertitem>
      <alertitem>
        <alert>Information Disclosure</alert>
        <riskdesc>Informational (Low)</riskdesc>
        <desc>Server version exposed</desc>
        <solution>Remove server header</solution>
        <reference></reference>
        <cweid>200</cweid>
      </alertitem>
    </alerts>
  </site>
</OWASPZAPReport>
"""

# Mirrors real Fortify FVDL output (verified against two real .fpr samples,
# see services/parsers/fortify.py's comments for the full story) -- NOT a
# hypothetical schema. Key things a naive reading of Fortify's docs misses:
# - Two different <Rule> shapes share the same GUID space: a bare
#   "ruleID"-keyed reference (rule002 below, no metadata) and the real
#   "id"-keyed definition (rule001) carrying the CWE mapping inside
#   <MetaInfo><Group name="altcategoryCWE">.
# - Per-vulnerability category/severity live in <ClassInfo>, not directly on
#   <Vulnerability> -- Type/Subtype combine into the title (Fortify's own
#   category naming already looks like "Type - Subtype").
# - Source location is a "path"/"line" attribute pair on <SourceLocation>,
#   not <FilePath>/<LineStart> text elements.
# - <Description classID="..."> carries templated rich text
#   (<Content><Paragraph>...<Replace key="X"/>...) matched by ClassID, not a
#   plain description anywhere near the Vulnerability itself.
FVDL_XML = b"""<?xml version="1.0"?>
<FVDL>
  <EngineData>
    <RuleInfo>
      <Rule ruleID="class001"/>
      <Rule id="class001">
        <MetaInfo>
          <Group name="altcategoryCWE">CWE ID 89</Group>
        </MetaInfo>
      </Rule>
    </RuleInfo>
  </EngineData>
  <Description classID="class001" contentType="preformatted">
    <Abstract>&lt;Content&gt;&lt;Paragraph&gt;Untrusted input is used in &lt;Replace key="PrimaryLocation.file"/&gt;.&lt;/Paragraph&gt;&lt;/Content&gt;</Abstract>
    <Explanation>&lt;Content&gt;&lt;Paragraph&gt;SQL injection allows attackers to alter queries.&lt;/Paragraph&gt;&lt;/Content&gt;</Explanation>
    <Recommendations>&lt;Content&gt;Use parameterized queries.&lt;/Content&gt;</Recommendations>
  </Description>
  <Vulnerabilities>
    <Vulnerability>
      <ClassInfo>
        <ClassID>class001</ClassID>
        <Type>SQL Injection</Type>
      </ClassInfo>
      <InstanceInfo>
        <InstanceID>abc123</InstanceID>
        <InstanceSeverity>3.0</InstanceSeverity>
      </InstanceInfo>
      <AnalysisInfo>
        <Unified>
          <Trace>
            <Primary>
              <Entry>
                <Node>
                  <SourceLocation path="src/auth.java" line="55"/>
                </Node>
              </Entry>
            </Primary>
          </Trace>
        </Unified>
      </AnalysisInfo>
    </Vulnerability>
    <Vulnerability>
      <ClassInfo>
        <ClassID>class001</ClassID>
        <Type>SQL Injection</Type>
      </ClassInfo>
      <InstanceInfo>
        <InstanceID>xyz789</InstanceID>
        <InstanceSeverity>4.0</InstanceSeverity>
      </InstanceInfo>
      <AnalysisInfo>
        <Unified>
          <Trace>
            <Primary>
              <Entry>
                <Node>
                  <SourceLocation path="src/db.java" line="101"/>
                </Node>
              </Entry>
            </Primary>
          </Trace>
        </Unified>
      </AnalysisInfo>
    </Vulnerability>
  </Vulnerabilities>
</FVDL>
"""

DEPCHECK_XML = b"""<?xml version="1.0"?>
<analysis>
  <dependencies>
    <dependency>
      <fileName>lodash-4.17.15.tgz</fileName>
      <filePath>/app/node_modules/lodash-4.17.15.tgz</filePath>
      <vulnerabilities>
        <vulnerability>
          <name>CVE-2021-1234</name>
          <severity>High</severity>
          <description>Prototype pollution vulnerability in lodash</description>
          <cwe>CWE-89</cwe>
          <cvssV3>
            <baseScore>7.5</baseScore>
          </cvssV3>
        </vulnerability>
      </vulnerabilities>
    </dependency>
    <dependency>
      <fileName>clean-lib-1.0.0.tgz</fileName>
      <filePath>/app/node_modules/clean-lib-1.0.0.tgz</filePath>
      <vulnerabilities/>
    </dependency>
  </dependencies>
</analysis>
"""


# The dependency-check CLI's real XML output always declares a default
# namespace on <analysis> — unlike DEPCHECK_XML above, which is namespace-free
# and therefore doesn't exercise the bug this fixture is meant to catch.
DEPCHECK_XML_NAMESPACED = b"""<?xml version="1.0"?>
<analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.4.1.xsd">
  <dependencies>
    <dependency>
      <fileName>lodash-4.17.15.tgz</fileName>
      <filePath>/app/node_modules/lodash-4.17.15.tgz</filePath>
      <vulnerabilities>
        <vulnerability>
          <name>CVE-2021-1234</name>
          <severity>High</severity>
          <description>Prototype pollution vulnerability in lodash</description>
          <cwe>CWE-89</cwe>
          <cvssV3>
            <baseScore>7.5</baseScore>
          </cvssV3>
        </vulnerability>
      </vulnerabilities>
    </dependency>
  </dependencies>
</analysis>
"""


def _bytes_io(data: bytes) -> io.BytesIO:
    return io.BytesIO(data)


def _json_io(obj: dict | list) -> io.BytesIO:
    return io.BytesIO(json.dumps(obj).encode())


def _make_fpr(fvdl_content: bytes) -> io.BytesIO:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("audit.fvdl", fvdl_content)
    buf.seek(0)
    return buf


# ---------------------------------------------------------------------------
# Trivy
# ---------------------------------------------------------------------------

class TestTrivyParser(unittest.TestCase):
    def setUp(self):
        self.parser = TrivyParser()

    def test_parses_vulnerability(self):
        findings = self.parser.parse(_json_io(TRIVY_JSON), "trivy.json")
        vuln = next(f for f in findings if "CVE-2021-1234" in f.title)
        self.assertEqual(vuln.severity, "High")
        self.assertEqual(vuln.component_name, "lodash")
        self.assertEqual(vuln.component_version, "4.17.15")
        self.assertEqual(vuln.cve, "CVE-2021-1234")
        self.assertEqual(vuln.cvssv3_score, 7.5)
        self.assertIn("package-lock.json", vuln.file_path)
        self.assertIn("package-lock.json", vuln.unique_id_from_tool)

    def test_unique_id_strips_volatile_image_tag_but_keeps_file_path(self):
        """Regression: a CI pipeline that builds a fresh image per commit
        (tag = commit hash) produced a different unique_id_from_tool on every
        single reimport for the same OS-package vulnerability, since the tag
        was baked into the dedup key — findings got closed and recreated on
        every build instead of staying matched. file_path is untouched
        (display should still show the real, specific target)."""
        data = {"Results": [{
            "Target": "registry.example.com/app:a1b2c3d4 (ubuntu 24.04)",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-1111", "PkgName": "libc6",
                "InstalledVersion": "2.35", "Severity": "HIGH", "Description": "d"
            }]
        }]}
        build_a = self.parser.parse(_json_io(data), "trivy.json")[0]

        data["Results"][0]["Target"] = "registry.example.com/app:z9y8x7w6 (ubuntu 24.04)"
        build_b = self.parser.parse(_json_io(data), "trivy.json")[0]

        self.assertEqual(build_a.unique_id_from_tool, build_b.unique_id_from_tool)
        self.assertNotEqual(build_a.file_path, build_b.file_path)

    def test_trivy_marks_os_packages_outside_language_registry_scope(self):
        data = {"Results": [{
            "Target": "ubuntu:24.04", "Class": "os-pkgs", "Type": "ubuntu",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-1111", "PkgName": "diffutils",
                "InstalledVersion": "1:3.10-1build1", "Severity": "HIGH",
                "Description": "d",
            }],
        }]}
        finding = self.parser.parse(_json_io(data), "trivy.json")[0]
        self.assertIn('os-package', finding.tags)
        self.assertNotIn('sca', finding.tags)

    def _vulnerability_tags(self, result):
        """The tags of the one finding of a one-result, one-vulnerability report."""
        data = {"Results": [dict(result, Vulnerabilities=[{
            "VulnerabilityID": "CVE-2019-18276", "PkgName": "bash", "InstalledVersion": "5.0-4",
            "Severity": "LOW", "Description": "d"}])]}
        (finding,) = self.parser.parse(_json_io(data), "trivy.json")
        return finding.tags

    def test_a_result_without_a_class_is_an_os_package_when_its_type_is_an_os_family(self):
        """Trivy before 0.20 wrote no `Class`: a result named `debian (debian 10.8)` of `Type` `debian` is OS packages,
        and used to be tagged `sca` like a library."""
        for family in ("debian", "ubuntu", "alpine", "redhat", "centos", "rocky", "alma", "amazon", "oracle", "photon",
                       "fedora", "wolfi", "chainguard", "azurelinux", "cbl-mariner", "opensuse-leap", "sles", "slem",
                       # the names Trivy called a family before it renamed them
                       "opensuse.leap", "opensuse.tumbleweed", "suse linux enterprise server", "amazon linux",
                       "debian gnu/linux", "Debian", "UBUNTU"):
            with self.subTest(family=family):
                self.assertEqual(self._vulnerability_tags({"Target": f"app ({family} 1.0)", "Type": family}),
                                 ["trivy", "os-package"])

    def test_a_result_without_a_class_is_a_library_when_its_type_is_not_an_os_family(self):
        for result in ({"Target": "Gemfile.lock", "Type": "bundler"}, {"Target": "Java", "Type": "jar"},
                       {"Target": "app/package-lock.json", "Type": "npm"},
                       # activestate has only language packages (Trivy's OSType.HasOSPackages is false for it)
                       {"Target": "app (activestate 1.0)", "Type": "activestate"},
                       # neither a Class nor a Type says nothing: a library, as it always was
                       {"Target": "registry.example.com/app:a1b2c3d4 (ubuntu 24.04)"},
                       {"Target": "debian (debian 10.8)", "Type": ""}):
            with self.subTest(result=result):
                self.assertEqual(self._vulnerability_tags(result)[:2], ["trivy", "sca"])

    def test_the_class_decides_when_there_is_one_whatever_the_type_says(self):
        self.assertEqual(self._vulnerability_tags({"Target": "app", "Class": "lang-pkgs", "Type": "debian"}),
                         ["trivy", "sca"])
        self.assertEqual(self._vulnerability_tags({"Target": "app", "Class": "os-pkgs", "Type": "jar"}),
                         ["trivy", "os-package"])
        self.assertEqual(self._vulnerability_tags({"Target": "app", "Class": "os-pkgs"}), ["trivy", "os-package"])

    def test_an_os_package_without_a_class_keeps_its_identity_and_gains_no_ecosystem(self):
        data = {"Results": [{"Target": "debian (debian 10.8)", "Type": "debian", "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2019-18276", "PkgName": "bash", "InstalledVersion": "5.0-4",
            "Severity": "LOW", "Description": "d"}]}]}
        (finding,) = self.parser.parse(_json_io(data), "trivy.json")
        self.assertEqual(finding.unique_id_from_tool, "debian (debian 10.8)|CVE-2019-18276|bash")
        self.assertEqual((finding.ecosystem, finding.purl_namespace), ("", ""))

    def test_the_legacy_sample_is_all_os_packages(self):
        """DefectDojo's pre-0.20 output (a bare array, no `Class`): 93 Debian packages, none a library."""
        from tests import parser_fixtures as fx
        findings = fx.parse_fixture("Trivy Scan", "real-defectdojo-legacy-many-vulns.json").findings
        self.assertEqual(len(findings), 93)
        self.assertEqual({tuple(f.tags) for f in findings}, {("trivy", "os-package")})

    def test_trivy_persists_language_package_purl_hints(self):
        data = {"Results": [{
            "Target": "app.jar", "Class": "lang-pkgs", "Type": "jar",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-2222", "PkgName": "shared-logging",
                "InstalledVersion": "1.0.0", "Severity": "HIGH", "Description": "d",
                "PkgIdentifier": {"PURL": "pkg:maven/com.example.northwind/shared-logging@1.0.0"},
            }],
        }]}
        finding = self.parser.parse(_json_io(data), "trivy.json")[0]
        self.assertEqual(finding.ecosystem, 'maven')
        self.assertEqual(finding.purl_namespace, 'com.example.northwind')
        self.assertIn('ecosystem:maven', finding.tags)

    def test_parses_misconfiguration(self):
        findings = self.parser.parse(_json_io(TRIVY_JSON), "trivy.json")
        misconfig = next(f for f in findings if "KSV001" in f.title)
        self.assertEqual(misconfig.severity, "Medium")
        self.assertIn("misconfig", misconfig.tags)

    def test_parses_secret(self):
        findings = self.parser.parse(_json_io(TRIVY_JSON), "trivy.json")
        secret = next(f for f in findings if "Secret" in f.title)
        self.assertEqual(secret.severity, "Critical")
        self.assertEqual(secret.line, 12)
        self.assertIn("secret", secret.tags)

    def test_severity_normalization_unknown(self):
        data = {"Results": [{"Target": "t", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-X", "PkgName": "p", "InstalledVersion": "1",
             "Severity": "UNKNOWN", "Description": "d"}
        ]}]}
        findings = self.parser.parse(_json_io(data), "t.json")
        self.assertEqual(findings[0].severity, "Info")

    def test_severity_normalization_negligible(self):
        data = {"Results": [{"Target": "t", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-X", "PkgName": "p", "InstalledVersion": "1",
             "Severity": "NEGLIGIBLE", "Description": "d"}
        ]}]}
        findings = self.parser.parse(_json_io(data), "t.json")
        self.assertEqual(findings[0].severity, "Info")

    def test_empty_results_returns_empty_list(self):
        findings = self.parser.parse(_json_io({"Results": []}), "t.json")
        self.assertEqual(findings, [])

    def test_non_cve_vuln_id_clears_cve_field(self):
        data = {"Results": [{"Target": "t", "Vulnerabilities": [
            {"VulnerabilityID": "GHSA-1234", "PkgName": "p", "InstalledVersion": "1",
             "Severity": "HIGH", "Description": "d"}
        ]}]}
        findings = self.parser.parse(_json_io(data), "t.json")
        self.assertEqual(findings[0].cve, "")


# ---------------------------------------------------------------------------
# Snyk
# ---------------------------------------------------------------------------

class TestSnykParser(unittest.TestCase):
    def setUp(self):
        self.parser = SnykParser()

    def test_parses_single_project(self):
        findings = self.parser.parse(_json_io(SNYK_SINGLE), "snyk.json")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertIn("lodash", f.title)
        self.assertEqual(f.severity, "High")
        self.assertEqual(f.cve, "CVE-2021-1234")
        # PARSE-04 D10: the advisory in one package version of one project.
        self.assertEqual(f.unique_id_from_tool, "SNYK-JS-LODASH-1040724|lodash@4.17.15|")
        self.assertEqual(f.cvssv3_score, 7.4)
        self.assertEqual(f.mitigation, "Upgrade to 4.17.21")

    def test_parses_multi_project(self):
        findings = self.parser.parse(_json_io(SNYK_MULTI), "snyk.json")
        self.assertEqual(len(findings), 1)

    def test_refs_joined_by_newline(self):
        findings = self.parser.parse(_json_io(SNYK_SINGLE), "snyk.json")
        self.assertIn("snyk.io", findings[0].refs)

    def test_empty_vulnerabilities(self):
        findings = self.parser.parse(_json_io({"vulnerabilities": []}), "snyk.json")
        self.assertEqual(findings, [])

    def test_severity_normalization_critical(self):
        data = {"vulnerabilities": [
            {"id": "X", "packageName": "p", "title": "T",
             "severity": "critical", "version": "1", "identifiers": {}}
        ]}
        findings = self.parser.parse(_json_io(data), "s.json")
        self.assertEqual(findings[0].severity, "Critical")


# ---------------------------------------------------------------------------
# SARIF
# ---------------------------------------------------------------------------

class TestSARIFParser(unittest.TestCase):
    def setUp(self):
        self.parser = SARIFParser()

    # --- snippet embedding -------------------------------------------------

    def _semgrep_with_snippet(self, snippet, uri="templates/x.html", line=3, end_line=4):
        return {"runs": [{
            "tool": {"driver": {"name": "Semgrep OSS", "rules": [
                {"id": "rules.xss", "properties": {"tags": ["CWE-79: Cross-site Scripting"]}}]}},
            "results": [{"ruleId": "rules.xss", "message": {"text": "XSS here"},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": uri},
                             "region": {"startLine": line, "endLine": end_line,
                                        "snippet": {"text": snippet}}}}]}]}]}

    def test_snippet_markup_is_escaped_into_the_description(self):
        """The snippet is a verbatim slice of the scanned repository and the
        description is rendered as HTML. A snippet out of an HTML template or a
        JS file would otherwise execute in the browser of every analyst who
        opened the finding."""
        payload = self._semgrep_with_snippet(
            "<img src=x onerror=alert(1)>\n<script>steal()</script>")
        f = self.parser.parse(_json_io(payload), "s.sarif")[0]

        self.assertNotIn("<img", f.description)
        self.assertNotIn("<script>", f.description)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", f.description)
        self.assertIn("&lt;script&gt;", f.description)

    def test_snippet_is_emitted_as_a_real_code_block(self):
        """Nothing renders markdown in the description, so ``` fences reached
        the page as literal backticks instead of a code block."""
        payload = self._semgrep_with_snippet("return redirect(url)", uri="app.py")
        f = self.parser.parse(_json_io(payload), "s.sarif")[0]

        self.assertIn('<pre><code class="language-python">', f.description)
        self.assertIn("return redirect(url)", f.description)
        self.assertNotIn("```", f.description)

    def test_snippet_block_names_the_line_range(self):
        payload = self._semgrep_with_snippet("x = 1", uri="app.py", line=3, end_line=7)
        f = self.parser.parse(_json_io(payload), "s.sarif")[0]
        self.assertIn("<code>app.py:3-7</code>", f.description)

    def test_component_name_is_not_set_for_source_findings(self):
        """component_name is how a finding is recognised as a dependency:
        `bool(component_name) and line is None` routes an AI review to the
        package/advisory prompt. Mirroring file_path into it sent line-less
        Semgrep results down that path, and made the file:line badge in the
        findings tables unreachable."""
        payload = self._semgrep_with_snippet("x = 1", uri="app.py")
        f = self.parser.parse(_json_io(payload), "s.sarif")[0]
        self.assertFalse(f.component_name)
        self.assertEqual(f.file_path, "app.py")

    def test_runner_checkout_prefix_is_not_persisted_as_repository_path(self):
        payload = self._semgrep_with_snippet(
            "dangerous(value)", uri="file:///workspace/src/routes/projects.py",
            line=12, end_line=12)
        f = self.parser.parse(_json_io(payload), "s.sarif")[0]

        self.assertEqual(f.file_path, "routes/projects.py")
        self.assertIn("<code>routes/projects.py:12</code>", f.description)

    def test_every_form_of_the_runner_prefix_is_removed_and_nothing_else(self):
        """SEC-04: the 22 Sep manual scan predates the prefix cleanup and stored
        /workspace/src/... paths, which duplicated every later finding. Every
        spelling the runner can produce is removed; a lookalike directory and
        other absolute paths are left as they are."""
        cases = {
            "file:///workspace/src/routes/projects.py": "routes/projects.py",
            "/workspace/src/routes/projects.py": "routes/projects.py",
            "workspace/src/routes/projects.py": "routes/projects.py",
            "./workspace/src/routes/projects.py": "routes/projects.py",
            "/workspace/srcother/routes/projects.py": "/workspace/srcother/routes/projects.py",
            "/opt/elsewhere/routes/projects.py": "/opt/elsewhere/routes/projects.py",
            "routes/projects.py": "routes/projects.py",
        }
        for uri, expected in cases.items():
            with self.subTest(uri=uri):
                payload = self._semgrep_with_snippet("dangerous(value)", uri=uri, line=12, end_line=12)
                self.assertEqual(self.parser.parse(_json_io(payload), "s.sarif")[0].file_path, expected)

    def test_tag_order_is_stable_across_parses(self):
        """set() deduplicated but did not preserve order, so the stored tag
        JSON churned on every re-import of the same report."""
        payload = self._semgrep_with_snippet("x = 1", uri="app.py")
        a = self.parser.parse(_json_io(payload), "s.sarif")[0].tags
        b = self.parser.parse(_json_io(payload), "s.sarif")[0].tags
        self.assertEqual(a, b)
        self.assertEqual(len(a), len(set(a)))

    def test_error_level_maps_to_high(self):
        findings = self.parser.parse(_json_io(SARIF_JSON), "result.sarif")
        error_findings = [f for f in findings if f.file_path == "src/login.py"]
        self.assertEqual(error_findings[0].severity, "High")

    def test_warning_level_maps_to_medium(self):
        findings = self.parser.parse(_json_io(SARIF_JSON), "result.sarif")
        self.assertTrue(any(f.severity == "Medium" for f in findings))

    def test_note_level_maps_to_low(self):
        findings = self.parser.parse(_json_io(SARIF_JSON), "result.sarif")
        self.assertTrue(any(f.severity == "Low" for f in findings))

    def test_cwe_extracted_from_help_uri(self):
        findings = self.parser.parse(_json_io(SARIF_JSON), "result.sarif")
        cwe_findings = [f for f in findings if f.cwe]
        self.assertGreater(len(cwe_findings), 0)
        self.assertEqual(cwe_findings[0].cwe, "89")

    def test_correlation_guid_used_as_unique_id(self):
        findings = self.parser.parse(_json_io(SARIF_JSON), "result.sarif")
        first = findings[0]
        self.assertEqual(first.unique_id_from_tool, "guid-abc-123")

    def test_unique_id_fallback_when_no_guid(self):
        # The second result has no correlationGuid and no locations → falls back to ruleId
        findings = self.parser.parse(_json_io(SARIF_JSON), "result.sarif")
        no_location = [f for f in findings if not f.file_path]
        self.assertTrue(all(f.unique_id_from_tool for f in no_location))

    def test_line_number_extracted(self):
        findings = self.parser.parse(_json_io(SARIF_JSON), "result.sarif")
        first = findings[0]
        self.assertEqual(first.line, 42)

    def test_empty_runs_returns_empty_list(self):
        findings = self.parser.parse(_json_io({"runs": []}), "r.sarif")
        self.assertEqual(findings, [])

    def test_cwe_and_snippet_extracted_from_properties_and_region(self):
        semgrep_sarif = {
            "runs": [{
                "tool": {
                    "driver": {
                        "rules": [{
                            "id": "flask.open-redirect",
                            "shortDescription": {"text": "Open redirect in Flask"},
                            "fullDescription": {"text": "Untrusted redirect target"},
                            "help": {"markdown": "Use url_for instead of raw user input."},
                            "helpUri": "https://semgrep.dev/r/flask.open-redirect",
                            "properties": {
                                "precision": "very-high",
                                "tags": [
                                    "CWE-601: URL Redirection to Untrusted Site",
                                    "OWASP-A01:2021 - Broken Access Control"
                                ]
                            }
                        }]
                    }
                },
                "results": [{
                    "ruleId": "flask.open-redirect",
                    "level": "error",
                    "message": {"text": "Open redirect detected"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "routes/views.py"},
                            "region": {
                                "startLine": 10,
                                "endLine": 12,
                                "snippet": {"text": "return redirect(request.args.get('next'))"}
                            }
                        }
                    }]
                }]
            }]
        }
        findings = self.parser.parse(_json_io(semgrep_sarif), "semgrep.sarif")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.cwe, "601")
        self.assertEqual(f.mitigation, "Use url_for instead of raw user input.")
        # The location belongs in file_path/line. component_name stays empty:
        # it is what marks a finding as a dependency downstream.
        self.assertEqual(f.file_path, "routes/views.py")
        self.assertEqual(f.line, 10)
        self.assertFalse(f.component_name)
        self.assertIn("return redirect(request.args.get(&#x27;next&#x27;))", f.description)

    def test_parse_sarif_strips_promo_and_extracts_refs(self):
        semgrep_sarif = {
            "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "Semgrep OSS",
                        "rules": [{
                            "id": "flask.open-redirect",
                            "help": {
                                "markdown": (
                                    "Consider using url_for to generate trusted URLs.\n\n"
                                    "#### 💎 Enable cross-file analysis and Pro rules for free at <a href='https://sg.run/pro'>sg.run/pro</a>\n\n"
                                    "<b>References:</b>\n"
                                    " - [Semgrep Rule](https://semgrep.dev/r/flask.open-redirect)\n"
                                    " - [https://owasp.org/Top10/A01_2021-Broken_Access_Control/](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)\n"
                                )
                            },
                            "helpUri": "https://semgrep.dev/r/flask.open-redirect"
                        }]
                    }
                },
                "results": [{
                    "ruleId": "flask.open-redirect",
                    "level": "warning",
                    "message": {"text": "Open redirect detected"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "app.py"},
                            "region": {"startLine": 15}
                        }
                    }]
                }]
            }]
        }
        findings = self.parser.parse(_json_io(semgrep_sarif), "semgrep.sarif")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.mitigation, "Consider using url_for to generate trusted URLs.")
        self.assertNotIn("sg.run/pro", f.mitigation)
        self.assertNotIn("References:", f.mitigation)
        self.assertIn("https://semgrep.dev/r/flask.open-redirect", f.refs)
        self.assertIn("https://owasp.org/Top10/A01_2021-Broken_Access_Control/", f.refs)

    def test_parse_sarif_concise_title(self):
        semgrep_sarif = {
            "version": "2.1.0",
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "Semgrep OSS",
                        "rules": [{
                            "id": "python.flask.security.xss.audit.explicit-unescape-with-markup.explicit-unescape-with-markup",
                            "properties": {
                                "precision": "very-high",
                                "tags": [
                                    "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
                                    "security"
                                ]
                            }
                        }]
                    }
                },
                "results": [{
                    "ruleId": "python.flask.security.xss.audit.explicit-unescape-with-markup.explicit-unescape-with-markup",
                    "level": "error",
                    "message": {
                        "text": "Detected explicitly unescaped content using 'Markup()'. This permits the unescaped data to include unescaped HTML which could result in cross-site scripting. Ensure this data is not externally controlled."
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "routes/config.py"},
                            "region": {"startLine": 120}
                        }
                    }]
                }]
            }]
        }
        findings = self.parser.parse(_json_io(semgrep_sarif), "semgrep.sarif")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.title, "CWE-79: Cross-site Scripting (routes/config.py:120)")
        # The full diagnostic text must be preserved in description
        self.assertIn("Detected explicitly unescaped content", f.description)
        self.assertIn("semgrep", f.tags)
        self.assertIn("security", f.tags)
        self.assertIn("semgrep-precision:very-high", f.tags)

    def test_detect_tool_name_identifies_semgrep(self):
        semgrep_sarif = {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Semgrep OSS"}}, "results": []}]
        }
        name = SARIFParser.detect_tool_name(_json_io(semgrep_sarif))
        self.assertEqual(name, "Semgrep")

    def test_describe_report_reports_semgrep_tool_name(self):
        semgrep_sarif = {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Semgrep OSS"}}, "results": []}]
        }
        valid, complete, diags, coverage = self.parser.describe_report(_json_io(semgrep_sarif), "test.sarif")
        self.assertTrue(valid)
        self.assertEqual(coverage.get("tool_name"), "Semgrep")



# ---------------------------------------------------------------------------
# ZAP
# ---------------------------------------------------------------------------

class TestZAPParser(unittest.TestCase):
    def setUp(self):
        self.parser = ZAPParser()

    def test_creates_one_finding_per_instance(self):
        findings = self.parser.parse(_bytes_io(ZAP_XML), "zap.xml")
        xss_findings = [f for f in findings if "Cross Site Scripting" in f.title]
        self.assertEqual(len(xss_findings), 2)

    def test_severity_high_from_riskdesc(self):
        findings = self.parser.parse(_bytes_io(ZAP_XML), "zap.xml")
        high = [f for f in findings if "Cross Site Scripting" in f.title]
        self.assertTrue(all(f.severity == "High" for f in high))

    def test_informational_riskdesc_maps_to_info(self):
        findings = self.parser.parse(_bytes_io(ZAP_XML), "zap.xml")
        info_findings = [f for f in findings if "Information Disclosure" in f.title]
        self.assertEqual(info_findings[0].severity, "Info")

    def test_cwe_extracted(self):
        findings = self.parser.parse(_bytes_io(ZAP_XML), "zap.xml")
        xss = [f for f in findings if "Cross Site Scripting" in f.title][0]
        self.assertEqual(xss.cwe, "79")

    def test_alert_without_instances_creates_one_finding(self):
        findings = self.parser.parse(_bytes_io(ZAP_XML), "zap.xml")
        info_findings = [f for f in findings if "Information Disclosure" in f.title]
        self.assertEqual(len(info_findings), 1)

    def test_unique_id_includes_uri_and_param(self):
        findings = self.parser.parse(_bytes_io(ZAP_XML), "zap.xml")
        xss = [f for f in findings if "Cross Site Scripting" in f.title]
        for f in xss:
            self.assertIn("Cross Site Scripting", f.unique_id_from_tool)


# ---------------------------------------------------------------------------
# Fortify
# ---------------------------------------------------------------------------

def assert_fortify_sample_populated(test, findings, expected):
    """The checks of a sample FPR whose every finding has a rule description, a recommendation, a source file and a
    source archive (the synthetic test here and the private real-report test in `test_parsers_real_reports.py` run the
    same ones). Returns (with CWE, with OWASP 2025 tag, with Top 25 tag) for the caller's own thresholds."""
    test.assertEqual(len(findings), expected)
    with_cwe = sum(1 for f in findings if f.cwe)
    with_path = sum(1 for f in findings if f.file_path)
    with_real_description = sum(1 for f in findings if not f.description.startswith("Fortify finding of type"))
    with_mitigation = sum(1 for f in findings if f.mitigation)
    with_snippet = sum(1 for f in findings if "<h4>Vulnerable Code" in f.description)
    with_owasp2025 = sum(1 for f in findings if any("2025" in t for t in f.tags))
    with_top25 = sum(1 for f in findings if "CWE-Top25" in f.tags)
    test.assertEqual(with_path, expected)
    test.assertEqual(with_real_description, expected)
    test.assertEqual(with_mitigation, expected)
    test.assertEqual(with_snippet, expected)
    # Every template slot is filled or replaced by its generic sentence.
    import re
    unfilled = [f.unique_id_from_tool for f in findings
                if re.search(r'\[(?:Primary|Enclosing|Source|Sink)\w*(?:\.\w+)?\]',
                             f.description + f.mitigation)]
    test.assertEqual(unfilled, [])
    return with_cwe, with_owasp2025, with_top25


class TestFortifyParser(unittest.TestCase):
    def setUp(self):
        self.parser = FortifyParser()

    def test_parses_fvdl_xml_directly(self):
        findings = self.parser.parse(_bytes_io(FVDL_XML), "audit.fvdl")
        self.assertEqual(len(findings), 2)

    def test_classinfo_type_used_as_title(self):
        findings = self.parser.parse(_bytes_io(FVDL_XML), "audit.fvdl")
        self.assertTrue(all("SQL Injection" in f.title for f in findings))
        f = next(x for x in findings if x.unique_id_from_tool == "abc123")
        self.assertEqual(f.title, "CWE-89: SQL Injection (src/auth.java:55)")

    def test_instance_severity_3_maps_to_high(self):
        findings = self.parser.parse(_bytes_io(FVDL_XML), "audit.fvdl")
        f = next(x for x in findings if x.unique_id_from_tool == "abc123")
        self.assertEqual(f.severity, "High")

    def test_instance_severity_4_maps_to_critical(self):
        findings = self.parser.parse(_bytes_io(FVDL_XML), "audit.fvdl")
        f = next(x for x in findings if x.unique_id_from_tool == "xyz789")
        self.assertEqual(f.severity, "Critical")

    def test_instance_id_stored_as_unique_id(self):
        findings = self.parser.parse(_bytes_io(FVDL_XML), "audit.fvdl")
        ids = {f.unique_id_from_tool for f in findings}
        self.assertIn("abc123", ids)
        self.assertIn("xyz789", ids)

    def test_file_path_and_line_extracted_from_source_location_attributes(self):
        findings = self.parser.parse(_bytes_io(FVDL_XML), "audit.fvdl")
        f = next(x for x in findings if x.unique_id_from_tool == "abc123")
        self.assertEqual(f.file_path, "src/auth.java")
        self.assertEqual(f.line, 55)

    def test_cwe_extracted_from_altcategory_group_not_ruleid_variant(self):
        """Regression: the empty ruleID-keyed Rule variant must not shadow
        the real id-keyed Rule that actually carries the CWE mapping."""
        findings = self.parser.parse(_bytes_io(FVDL_XML), "audit.fvdl")
        self.assertTrue(all(f.cwe == "89" for f in findings))

    def test_description_and_mitigation_extracted_from_description_block(self):
        """Regression: previously always the generic 'Fortify finding of
        type X' template -- real Abstract/Explanation/Recommendations text
        exists (keyed by ClassID) and must be used when present, with
        <Replace key="X"/> placeholders filled from the instance's own trace,
        never printed as "[X]" or left as raw XML."""
        findings = self.parser.parse(_bytes_io(FVDL_XML), "audit.fvdl")
        f = next(x for x in findings if x.unique_id_from_tool == "abc123")
        self.assertIn("Untrusted input is used in auth.java.", f.description)
        other = next(x for x in findings if x.unique_id_from_tool == "xyz789")
        self.assertIn("Untrusted input is used in db.java.", other.description)
        self.assertNotIn("[PrimaryLocation.file]", f.description)
        self.assertIn("SQL injection allows attackers", f.description)
        self.assertNotIn("<Content>", f.description)
        self.assertNotIn("<Paragraph>", f.description)
        # RPT-05: the recommendation is escaped HTML (a paragraph per paragraph, code examples as <pre>).
        self.assertEqual(f.mitigation, "<p>Use parameterized queries.</p>")

    def test_parses_fpr_zip_format(self):
        fpr = _make_fpr(FVDL_XML)
        findings = self.parser.parse(fpr, "audit.fpr")
        self.assertEqual(len(findings), 2)

    def test_invalid_content_is_refused(self):
        # PARSE-09 part 0: this used to document the silent exception bug (invalid content -> []). Content the
        # parser cannot read is refused now, never read as a scan with no findings.
        with self.assertRaises(ParseError):
            self.parser.parse(_bytes_io(b"not xml or zip"), "bad.fpr")

    def test_synthetic_fpr_populates_all_fields(self):
        """End-to-end on a hand-written FPR (`tests/fixtures/synthetic_reports/fortify-rule-examples.fvdl` with a source
        archive): the public twin of the private real-report test in `test_parsers_real_reports.py`."""
        from tests import synthetic_reports
        findings = self.parser.parse(io.BytesIO(synthetic_reports.fortify_example_fpr()), "demo-app.fpr")
        with_cwe, with_owasp2025, with_top25 = assert_fortify_sample_populated(self, findings, 4)
        self.assertEqual(with_cwe, 4)
        self.assertEqual(with_owasp2025, 4)
        self.assertEqual(with_top25, 3)                   # the SQL injection (x2) and path manipulation rules
        self.assertEqual(sorted(str(f.cwe) for f in findings), ['22', '327', '89', '89'])

    def test_a_synthetic_fpr_with_no_vulnerabilities_returns_no_findings_without_erroring(self):
        """A clean scan (an empty <Vulnerabilities/> block, e.g. a filtered or audited scan-policy export) must parse
        cleanly to an empty list, not raise. Hand-written public twin of the private real-export test."""
        from tests import synthetic_reports
        fpr = synthetic_reports.fortify_wrap(synthetic_reports.read('fortify-scan-metadata.fvdl'))
        self.assertEqual(self.parser.parse(io.BytesIO(fpr), "demo-web.fpr"), [])


# ---------------------------------------------------------------------------
# OWASP Dependency Check
# ---------------------------------------------------------------------------

class TestDependencyCheckParser(unittest.TestCase):
    def setUp(self):
        self.parser = DependencyCheckParser()

    def test_parses_vulnerability(self):
        findings = self.parser.parse(_bytes_io(DEPCHECK_XML), "report.xml")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.severity, "High")
        self.assertEqual(f.cve, "CVE-2021-1234")
        self.assertEqual(f.cvssv3_score, 7.5)

    def test_cwe_goes_to_the_cve_record_not_the_finding(self):
        """OWASP-06: a library's CWE is not a weakness in our code; it stays on the CVE (CVP-04)."""
        findings = self.parser.parse(_bytes_io(DEPCHECK_XML), "report.xml")
        self.assertEqual(findings[0].cwe, "")
        self.assertEqual(findings[0].cve_record["cwe_ids"], ["CWE-89"])

    def test_component_name_from_filename(self):
        findings = self.parser.parse(_bytes_io(DEPCHECK_XML), "report.xml")
        self.assertEqual(findings[0].component_name, "lodash-4.17.15.tgz")

    def test_unique_id_uses_filepath_and_cve(self):
        findings = self.parser.parse(_bytes_io(DEPCHECK_XML), "report.xml")
        self.assertIn("CVE-2021-1234", findings[0].unique_id_from_tool)

    def test_dependency_with_no_vulnerabilities_skipped(self):
        # clean-lib has no vulnerabilities → only 1 finding total
        findings = self.parser.parse(_bytes_io(DEPCHECK_XML), "report.xml")
        self.assertEqual(len(findings), 1)

    def test_non_cve_name_clears_cve_field(self):
        xml = b"""<analysis><dependencies><dependency>
          <fileName>lib.jar</fileName><filePath>/lib.jar</filePath>
          <vulnerabilities><vulnerability>
            <name>ADVISORY-999</name><severity>Low</severity>
            <description>d</description><cwe></cwe>
          </vulnerability></vulnerabilities>
        </dependency></dependencies></analysis>"""
        findings = self.parser.parse(_bytes_io(xml), "r.xml")
        self.assertEqual(findings[0].cve, "")

    def test_namespaced_xml_parses_correctly(self):
        """Regression: the real dependency-check CLI always emits XML with a
        default namespace declared on <analysis>
        (xmlns=".../dependency-check.X.Y.xsd"). findall(".//dependency") and
        findtext(...) with bare (unqualified) tag names silently match
        nothing against namespaced elements — no exception, just an empty
        result — so every real dependency-check XML report parsed to 0
        findings. Confirmed against a real 545KB report from CI: 0 findings
        before the fix, 3 after. DEPCHECK_XML (used above) is namespace-free
        and doesn't exercise this at all."""
        findings = self.parser.parse(_bytes_io(DEPCHECK_XML_NAMESPACED), "report.xml")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cve, "CVE-2021-1234")
        self.assertEqual(findings[0].severity, "High")
        self.assertEqual(findings[0].cvssv3_score, 7.5)

    def test_malformed_input_raises_instead_of_returning_empty(self):
        """Regression: a bare `except Exception: pass` used to swallow any
        parse failure and return [] — indistinguishable from a genuinely
        clean scan. routes/api_v2.py's import-scan endpoint already turns a
        raised exception into a proper 400 with the real reason; the parser
        just has to stop hiding it."""
        with self.assertRaises(Exception):
            self.parser.parse(_bytes_io(b"<not><valid"), "broken.xml")

    # -----------------------------------------------------------------------
    # component_name / component_version split
    #
    # Regression: fileName's own format isn't consistent across
    # Dependency-Check's analyzers ("hono" bare vs "reportlab:4.5.1"
    # combined) — component_name carried the whole raw fileName and
    # component_version was never set at all, so some findings displayed a
    # clean "Component: hono / Version: 4.12.18" and others showed
    # "Component: react-router:7.18.1 / Version: N/A" depending on which
    # analyzer produced that entry. Confirmed against a real report
    # (dependency-check-report-2.json/.xml): dependencies carry their own
    # Package URL identifier ("pkg:pypi/reportlab@4.5.1") that reliably
    # separates name and version — prefer that over guessing from fileName.
    # -----------------------------------------------------------------------

    def test_xml_uses_purl_identifier_when_present(self):
        xml = b"""<analysis><dependencies><dependency>
          <fileName>reportlab:4.5.1</fileName><filePath>/app/poetry.lock:reportlab/4.5.1</filePath>
          <identifiers>
            <package confidence="HIGHEST"><id>pkg:pypi/reportlab@4.5.1</id></package>
          </identifiers>
          <vulnerabilities><vulnerability>
            <name>CVE-2024-0001</name><severity>High</severity><description>d</description>
          </vulnerability></vulnerabilities>
        </dependency></dependencies></analysis>"""
        findings = self.parser.parse(_bytes_io(xml), "r.xml")
        self.assertEqual(findings[0].component_name, "reportlab")
        self.assertEqual(findings[0].component_version, "4.5.1")

    def test_json_uses_purl_identifier_when_present(self):
        payload = {
            "dependencies": [{
                "fileName": "hono", "filePath": "/app/package-lock.json",
                "packages": [{"id": "pkg:npm/hono@4.12.18", "confidence": "HIGHEST"}],
                "vulnerabilities": [{"name": "CVE-2024-0002", "severity": "Medium", "description": "d"}],
            }]
        }
        findings = self.parser.parse(_json_io(payload), "r.json")
        self.assertEqual(findings[0].component_name, "hono")
        self.assertEqual(findings[0].component_version, "4.12.18")

    def test_falls_back_to_splitting_filename_when_no_purl(self):
        """No <identifiers>/<packages> at all — the "name:version" fileName
        format some analyzers produce must still get split, not left
        jammed into component_name with component_version empty."""
        xml = b"""<analysis><dependencies><dependency>
          <fileName>react-router:7.18.1</fileName><filePath>/app/node_modules/react-router</filePath>
          <vulnerabilities><vulnerability>
            <name>CVE-2024-0003</name><severity>High</severity><description>d</description>
          </vulnerability></vulnerabilities>
        </dependency></dependencies></analysis>"""
        findings = self.parser.parse(_bytes_io(xml), "r.xml")
        self.assertEqual(findings[0].component_name, "react-router")
        self.assertEqual(findings[0].component_version, "7.18.1")

    def test_bare_filename_with_no_colon_and_no_purl_is_unaffected(self):
        """Existing behavior for a fileName with no version info at all
        (e.g. a bare archive name) must be unchanged — nothing to split."""
        findings = self.parser.parse(_bytes_io(DEPCHECK_XML), "report.xml")
        self.assertEqual(findings[0].component_name, "lodash-4.17.15.tgz")
        self.assertEqual(findings[0].component_version, "")

    def test_xml_extracts_mitigation_from_description(self):
        xml = b"""<analysis><dependencies><dependency>
          <fileName>netty-codec-http2:4.1.100.Final</fileName><filePath>/netty.jar</filePath>
          <vulnerabilities><vulnerability>
            <name>CVE-2024-12345</name><severity>High</severity>
            <description>Netty HTTP/2 vulnerability. This issue is fixed in versions 4.1.136.Final and 4.2.16.Final. Please upgrade promptly.</description>
          </vulnerability></vulnerabilities>
        </dependency></dependencies></analysis>"""
        findings = self.parser.parse(_bytes_io(xml), "r.xml")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].mitigation, "This issue is fixed in versions 4.1.136.Final and 4.2.16.Final")

    def test_json_extracts_mitigation_from_description(self):
        payload = {
            "dependencies": [{
                "fileName": "apache-airflow", "filePath": "/app/requirements.txt",
                "packages": [{"id": "pkg:pypi/apache-airflow@3.2.0", "confidence": "HIGHEST"}],
                "vulnerabilities": [{
                    "name": "CVE-2024-9999", "severity": "High",
                    "description": "Information disclosure flaw. Users are advised to upgrade to `apache-airflow` 3.2.2 or later. As a defense-in-depth mitigation avoid storing secrets in plain text."
                }],
            }]
        }
        findings = self.parser.parse(_json_io(payload), "r.json")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].mitigation, "Users are advised to upgrade to `apache-airflow` 3.2.2 or later")


class TestExtractMitigationFromDescription(unittest.TestCase):
    """Unit tests for extract_mitigation_from_description()."""

    def test_fixed_in_versions_with_dots_not_truncated(self):
        # 1. Netty version with multiple dots in version
        desc1 = "Flaw in HTTP/2 handler. This issue is fixed in versions 4.1.136.Final and 4.2.16.Final."
        self.assertEqual(
            extract_mitigation_from_description(desc1),
            "This issue is fixed in versions 4.1.136.Final and 4.2.16.Final"
        )

        # 2. RELEASE date style version with hyphen and dots
        desc2 = "A security issue exists in MinIO. This is fixed in version RELEASE.2021-01-30T00-20-58Z, all users are advised to upgrade. As a workaround you can disable the feature."
        self.assertEqual(
            extract_mitigation_from_description(desc2),
            "This is fixed in version RELEASE.2021-01-30T00-20-58Z, all users are advised to upgrade"
        )

        desc3 = "This is fixed in version RELEASE.2021-03-04T00-53-13Z. As a workaround..."
        self.assertEqual(
            extract_mitigation_from_description(desc3),
            "This is fixed in version RELEASE.2021-03-04T00-53-13Z"
        )

    def test_patched_in_patterns(self):
        desc1 = "This issue has been patched in RELEASE.2026-03-17T21-25-16Z."
        self.assertEqual(
            extract_mitigation_from_description(desc1),
            "This issue has been patched in RELEASE.2026-03-17T21-25-16Z"
        )

        desc2 = "This issue is patched in RELEASE.2023-03-20T20-16-18Z. There are no known workarounds."
        self.assertEqual(
            extract_mitigation_from_description(desc2),
            "This issue is patched in RELEASE.2023-03-20T20-16-18Z"
        )

        desc3 = "This issue has been patched in version 4.4.1."
        self.assertEqual(
            extract_mitigation_from_description(desc3),
            "This issue has been patched in version 4.4.1"
        )

    def test_upgrade_to_and_users_should_upgrade_patterns(self):
        desc1 = "Users are advised to upgrade to `apache-airflow` 3.2.2 or later. As a defense-in-depth mitigation..."
        self.assertEqual(
            extract_mitigation_from_description(desc1),
            "Users are advised to upgrade to `apache-airflow` 3.2.2 or later"
        )

        desc2 = "Users should upgrade to apache-airflow 3.3.0 or later, which masks sensitive values."
        self.assertEqual(
            extract_mitigation_from_description(desc2),
            "Users should upgrade to apache-airflow 3.3.0 or later, which masks sensitive values"
        )

    def test_subsequent_sentences_excluded(self):
        desc = "Memory corruption vulnerability in parser. This issue is resolved in 1.4.2. Workaround: sanitize input before passing to parser."
        self.assertEqual(
            extract_mitigation_from_description(desc),
            "This issue is resolved in 1.4.2"
        )

    def test_unrecognized_pattern_returns_empty(self):
        desc = "An arbitrary code execution vulnerability exists in the image processing pipeline when untrusted PNG files are parsed."
        self.assertEqual(extract_mitigation_from_description(desc), "")

    def test_empty_or_none_returns_empty(self):
        self.assertEqual(extract_mitigation_from_description(""), "")
        self.assertEqual(extract_mitigation_from_description(None), "")
        self.assertEqual(extract_mitigation_from_description("   "), "")

    def test_excessive_length_returns_empty(self):
        # A match longer than 300 characters should return empty rather than writing an enormous block
        very_long_desc = "This issue is fixed in " + ("a" * 350) + ". Upgrade immediately."
        self.assertEqual(extract_mitigation_from_description(very_long_desc), "")

    def test_soft_wrap_newline_in_fix_statement(self):
        # Finding #137656 real case: hard-wrapped line break inside fix statement
        desc = "Users should upgrade to apache-airflow 3.3.0 or later, which masks sensitive\nvalues in trigger kwargs returned by the API."
        self.assertEqual(
            extract_mitigation_from_description(desc),
            "Users should upgrade to apache-airflow 3.3.0 or later, which masks sensitive values in trigger kwargs returned by the API"
        )

    def test_details_block_excluded_to_avoid_false_positive_past_fixes(self):
        # Finding #159596 real case: unpatched vulnerability with <details> containing past fix
        desc = (
            "Prototype pollution flaw in axios library.\n"
            "Summary: A vulnerability exists in the merge function.\n"
            "Status: Currently unpatched, PR #10922 is open.\n\n"
            "<details><summary>Original Report</summary>\n"
            "Historical reference: This bug was previously fixed in v1.15.2.\n"
            "</details>"
        )
        self.assertEqual(extract_mitigation_from_description(desc), "")

    def test_late_position_remediation_extracted_beyond_800_chars(self):
        # Finding #157796 real case: legitimate remediation block late in a long report
        long_report_header = "Vulnerability description text. " * 60  # ~1920 chars
        desc = f"{long_report_header}\n\n### Remediation\n\nUpgrade to the patched release 2.4.1."
        self.assertEqual(
            extract_mitigation_from_description(desc),
            "Upgrade to the patched release 2.4.1"
        )

    def test_before_version_pattern_positive(self):
        # Real NVD advisory patterns
        cases = [
            ("SQLAlchemy before 0.7.0b4, as used in Keystone, allow remote attackers...", "SQLAlchemy before 0.7.0b4"),
            ("Apache Airflow before 3.3.0, the REST API task-instance detail...", "Apache Airflow before 3.3.0"),
            ("file before 5.19, as used in the Fileinfo component in PHP before 5.4.30...", "file before 5.19"),
            ("Open Whisper Signal app before 2.23.2 for iOS allows physically proximate...", "Open Whisper Signal app before 2.23.2"),
        ]
        for text, expected in cases:
            self.assertEqual(extract_mitigation_from_description(text), expected)

    def test_versions_as_subject_of_the_fix_statement(self):
        """Confirmed live on netty findings #164870/#164871/#164918, all three
        imported with a blank mitigation: GHSA text routinely puts the VERSIONS
        first ("Versions X and Y patch the issue."), so the verb is not
        followed by "in" and the fixed/patched/resolved-in pattern never fired.
        """
        desc = (
            "Netty is a network application framework for development of protocol "
            "servers and clients. Prior to versions 4.1.135.Final and 4.2.15.Final, "
            "Netty's `DnsResolveContext` insufficiently validates the bailiwick of "
            "NS records, enabling DNS Cache Poisoning. Versions 4.1.135.Final and "
            "4.2.15.Final patch the issue."
        )
        self.assertEqual(
            extract_mitigation_from_description(desc),
            "Versions 4.1.135.Final and 4.2.15.Final patch the issue",
        )

    def test_fix_verbs_other_than_patch_in_subject_form(self):
        for text, expected in [
            ("Something bad. Versions 1.2.3 and 4.5.6 fix the issue.",
             "Versions 1.2.3 and 4.5.6 fix the issue"),
            ("A flaw. Version 2.0.1 patches this.", "Version 2.0.1 patches this"),
            ("Broken. Versions 1.0, 2.0 and 3.0 resolve the problem.",
             "Versions 1.0, 2.0 and 3.0 resolve the problem"),
        ]:
            self.assertEqual(extract_mitigation_from_description(text), expected, text)

    def test_prior_to_versions_is_read_like_before(self):
        """"Prior to versions X and Y" is the same statement as "<product>
        before X" with a different preposition, which _BEFORE_VERSION_RE does
        not recognise."""
        self.assertEqual(
            extract_mitigation_from_description(
                "Prior to versions 3.1.0, 3.2.0 and 4.0.0, a thing was broken."),
            "Prior to versions 3.1.0, 3.2.0 and 4.0.0",
        )

    def test_explicit_fix_statement_wins_over_the_prior_to_fallback(self):
        """Both forms appear in the same netty advisory; the explicit fix
        statement is the more useful of the two and must be preferred."""
        desc = ("Prior to versions 1.2.3 and 4.5.6, it was broken. "
                "Versions 1.2.3 and 4.5.6 patch the issue.")
        self.assertEqual(
            extract_mitigation_from_description(desc),
            "Versions 1.2.3 and 4.5.6 patch the issue",
        )

    def test_still_never_guesses(self):
        """The new patterns must not turn version-free prose into a mitigation."""
        for text in (
            "No fix information whatsoever in this text.",
            "Versions of this library are affected.",
            "This version patches nothing in particular.",
        ):
            self.assertEqual(extract_mitigation_from_description(text), "", text)


    def test_before_temporal_usage_not_matched(self):
        # Temporal usage of "before" without version token must return empty
        desc = "The client verifies timestamps before verifying tlog inclusion in sigstore/tuf."
        self.assertEqual(extract_mitigation_from_description(desc), "")

    def test_paragraph_boundary_double_newline_not_crossed(self):
        # Double newline is paragraph break; pattern should not bleed across paragraphs
        desc = "Vulnerability overview with no fix info.\n\nThis issue is fixed in 2.0.1.\n\nNext paragraph details."
        self.assertEqual(
            extract_mitigation_from_description(desc),
            "This issue is fixed in 2.0.1"
        )



# ---------------------------------------------------------------------------
# Parser registry
# ---------------------------------------------------------------------------

def _mock_db(return_value=None):
    """Returns a minimal db_session mock whose .query(...).filter_by(...).first() returns return_value."""
    from unittest.mock import MagicMock
    session = MagicMock()
    session.query.return_value.filter_by.return_value.first.return_value = return_value
    return session


class TestGetParser(unittest.TestCase):
    # Predefined parsers are looked up by name dict — db_session not used for them.
    def test_trivy_scan_returns_trivy_parser(self):
        parser = get_parser("Trivy Scan", db_session=_mock_db())
        self.assertIsInstance(parser, TrivyParser)

    def test_snyk_scan_returns_snyk_parser(self):
        parser = get_parser("Snyk Scan", db_session=_mock_db())
        self.assertIsInstance(parser, SnykParser)

    def test_sarif_returns_sarif_parser(self):
        parser = get_parser("SARIF", db_session=_mock_db())
        self.assertIsInstance(parser, SARIFParser)

    def test_semgrep_returns_sarif_parser(self):
        parser = get_parser("Semgrep", db_session=_mock_db())
        self.assertIsInstance(parser, SARIFParser)

    def test_semgrep_scan_returns_sarif_parser(self):
        parser = get_parser("Semgrep Scan", db_session=_mock_db())
        self.assertIsInstance(parser, SARIFParser)

    def test_zap_scan_returns_zap_parser(self):
        parser = get_parser("ZAP Scan", db_session=_mock_db())
        self.assertIsInstance(parser, ZAPParser)

    def test_fortify_scan_returns_fortify_parser(self):
        parser = get_parser("Fortify Scan", db_session=_mock_db())
        self.assertIsInstance(parser, FortifyParser)

    def test_dependency_check_returns_dep_check_parser(self):
        parser = get_parser("Dependency Check Scan", db_session=_mock_db())
        self.assertIsInstance(parser, DependencyCheckParser)

    def test_unknown_scan_type_raises_parse_error(self):
        # db_session returns None → no custom parser found → ParseError
        with self.assertRaises(ParseError):
            get_parser("Nonexistent Scanner", db_session=_mock_db(return_value=None))

    def test_parse_error_message_includes_scan_type(self):
        try:
            get_parser("Mystery Tool", db_session=_mock_db(return_value=None))
        except ParseError as e:
            self.assertIn("Mystery Tool", str(e))


class TestParsePurl(unittest.TestCase):
    """Unit tests for the parse_purl() PURL parsing helper."""

    def test_pypi_purl(self):
        result = parse_purl('pkg:pypi/reportlab@4.5.1')
        self.assertIsNotNone(result)
        self.assertEqual(result['type'], 'pypi')
        self.assertEqual(result['name'], 'reportlab')
        self.assertEqual(result['version'], '4.5.1')
        self.assertEqual(result['namespace'], '')

    def test_npm_scoped_purl(self):
        result = parse_purl('pkg:npm/%40angular/core@16.2.0')
        self.assertIsNotNone(result)
        self.assertEqual(result['type'], 'npm')
        self.assertEqual(result['namespace'], '@angular')
        self.assertEqual(result['name'], 'core')
        self.assertEqual(result['version'], '16.2.0')

    def test_maven_purl(self):
        result = parse_purl('pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0')
        self.assertIsNotNone(result)
        self.assertEqual(result['type'], 'maven')
        self.assertEqual(result['namespace'], 'org.apache.logging.log4j')
        self.assertEqual(result['name'], 'log4j-core')
        self.assertEqual(result['version'], '2.17.0')

    def test_unknown_type_returns_dict(self):
        result = parse_purl('pkg:golang/github.com/foo/bar@1.0.0')
        self.assertIsNotNone(result)
        self.assertEqual(result['type'], 'golang')

    def test_invalid_purl_returns_none(self):
        self.assertIsNone(parse_purl('not-a-purl'))
        self.assertIsNone(parse_purl(''))
        self.assertIsNone(parse_purl(None))


class TestDependencyCheckEcosystem(unittest.TestCase):
    """Tests that DependencyCheckParser populates ecosystem/purl_namespace from PURLs."""

    def test_json_pypi_ecosystem(self):
        data = json.dumps({
            "dependencies": [{
                "fileName": "reportlab:4.5.1",
                "filePath": "/venv/lib/reportlab",
                "packages": [{"id": "pkg:pypi/reportlab@4.5.1"}],
                "vulnerabilities": [{
                    "name": "CVE-2020-28463",
                    "severity": "High",
                    "description": "Server-side request forgery"
                }]
            }]
        })
        parser = DependencyCheckParser()
        findings = parser.parse(io.BytesIO(data.encode()), "report.json")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].ecosystem, 'pypi')
        self.assertEqual(findings[0].purl_namespace, '')
        self.assertEqual(findings[0].component_name, 'reportlab')
        self.assertEqual(findings[0].component_version, '4.5.1')
        self.assertIn('ecosystem:pypi', findings[0].tags)

    def test_json_maven_ecosystem(self):
        data = json.dumps({
            "dependencies": [{
                "fileName": "log4j-core-2.17.0.jar",
                "filePath": "/app/lib/log4j-core-2.17.0.jar",
                "packages": [{"id": "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0"}],
                "vulnerabilities": [{
                    "name": "CVE-2021-44228",
                    "severity": "Critical",
                    "description": "Log4Shell"
                }]
            }]
        })
        parser = DependencyCheckParser()
        findings = parser.parse(io.BytesIO(data.encode()), "report.json")
        self.assertEqual(findings[0].ecosystem, 'maven')
        self.assertEqual(findings[0].purl_namespace, 'org.apache.logging.log4j')
        self.assertIn('ecosystem:maven', findings[0].tags)
        self.assertIn('purl-namespace:org.apache.logging.log4j', findings[0].tags)

    def test_no_purl_ecosystem_empty(self):
        """XML fixture without PURL identifiers → ecosystem stays empty."""
        parser = DependencyCheckParser()
        findings = parser.parse(_bytes_io(DEPCHECK_XML), "report.xml")
        self.assertEqual(findings[0].ecosystem, '')
        self.assertEqual(findings[0].purl_namespace, '')


if __name__ == "__main__":
    unittest.main()
