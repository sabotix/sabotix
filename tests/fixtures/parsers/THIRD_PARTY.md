# Third-party scan reports used as test fixtures

Real tool output that the parser tests read (PARSE-04). Every file below is
committed as published, except where the "Changed" column says otherwise. None
is customer data, a production dump or `.examples/` content. Taken 2026-09-29.

Each report has a golden summary next to it, `<report>.expected.json`, with the
hand check and the comparison to DefectDojo's own expectation for the same file
(`defectdojo` block); `tests/test_parse_04_real_samples.py` holds the parser to
it. "DefectDojo expects" is the finding count DefectDojo's unit test asserts.

Pinned sources:

- DefectDojo `8b12d80ae30904fed44f5a84ff71f28da14bebaf` (2026-09-28), `unittests/scans/`: BSD-3-Clause, text below.
- Gitleaks `b58d3f102cf3a2c84cb7f923d05c25c9b1aed84b`, `testdata/`: MIT, text below.
- Jenkins dependency-check-plugin `826c7c31ac3712eeaa4788768227110786efae50` (2026-09-04), `src/test/resources/`:
  Apache-2.0, full text in [LICENSE-Apache-2.0.txt](LICENSE-Apache-2.0.txt).
- Snyk CLI `22bb7c5d242cd5c7d17c2796b35fe4f85df8c72c` (2026-09-30), `test/`: Apache-2.0 (the repository's `LICENSE` is the
  Apache License 2.0 notice, "Copyright 2015 Snyk Ltd."; `package.json` says `Apache-2.0`; GitHub's detector answers
  NOASSERTION because the file is the notice, not the full text), full text in [LICENSE-Apache-2.0.txt](LICENSE-Apache-2.0.txt).
- Snyk go-application-framework `249e22b3160c987964e561896ef481240c5229b6` (2026-09-30), `pkg/local_workflows/testdata/`:
  Apache-2.0 (its `LICENSE` is the same notice, "Copyright Snyk Ltd. 2022"), full text as above.
- CycloneDX specification `1ce97b2a7b8cf2429da248560d2aa671c6bce74a` (2026-09-24), `tools/src/test/resources/`: Apache-2.0 (the repository's `LICENSE` is the
  Apache License 2.0, "Copyright OWASP Foundation"; GitHub's detector answers Apache-2.0), full text in
  [LICENSE-Apache-2.0.txt](LICENSE-Apache-2.0.txt).

No usable real sample was found for a Dependency-Check **JSON** report: DefectDojo has none, the
Dependency-Check and Jenkins repositories carry XML only, and the Sonar plugin repository that has JSON
reports declares no licence. The Dependency-Check JSON fixture stays synthetic (`findings.json`).

| File | Source | Licence | Bytes | Changed | DefectDojo expects |
|---|---|---|---|---|---|
| `Anchore Grype/real-defectdojo-check-all-fields.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/anchore_grype/check_all_fields.json) | BSD-3-Clause | 52,211 | unchanged | 5 (unittests/tools/test_anchore_grype_parser.py::test_check_all_fields) |
| `Anchore Grype/real-defectdojo-many-vulns4.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/anchore_grype/many_vulns4.json) | BSD-3-Clause | 21,443 | unchanged | 9 (unittests/tools/test_anchore_grype_parser.py::test_grype_parser_with_new_matcher_list) |
| `Bandit Scan/real-defectdojo-dd.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/bandit/dd.json) | BSD-3-Clause | 103,085 | unchanged | 47 (unittests/tools/test_bandit_parser.py::test_bandit_parser_has_many_findings_recent) |
| `Bandit Scan/real-defectdojo-many-vulns.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/bandit/many_vulns.json) | BSD-3-Clause | 311,379 | unchanged | 214 (unittests/tools/test_bandit_parser.py::test_bandit_parser_has_many_findings) |
| `CycloneDX SBOM/real-cyclonedx-spec-valid-vulnerability-1.6.xml` | [source](https://github.com/CycloneDX/specification/blob/1ce97b2a7b8cf2429da248560d2aa671c6bce74a/tools/src/test/resources/1.6/valid-vulnerability-1.6.xml) | Apache-2.0 | 19,514 | unchanged | — |
| `CycloneDX SBOM/real-defectdojo-issue-9277.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/cyclonedx/issue_9277.json) | BSD-3-Clause | 250,277 | unchanged | 14 (unittests/tools/test_cyclonedx_parser.py::test_cyclonedx_issue_9277) |
| `CycloneDX SBOM/real-defectdojo-jake2.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/cyclonedx/jake2.json) | BSD-3-Clause | 44,781 | unchanged | 7 (unittests/tools/test_cyclonedx_parser.py::test_cyclonedx_1_4_jake_json) |
| `CycloneDX SBOM/real-defectdojo-log4j.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/cyclonedx/log4j.json) | BSD-3-Clause | 19,113 | unchanged | 8 (unittests/tools/test_cyclonedx_parser.py::test_cyclonedx_1_4_json_cvssv31) |
| `CycloneDX SBOM/real-defectdojo-log4j.xml` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/cyclonedx/log4j.xml) | BSD-3-Clause | 22,172 | unchanged | 8 (unittests/tools/test_cyclonedx_parser.py::test_cyclonedx_1_4_xml_cvssv31) |
| `Dependency Check Scan/real-defectdojo-multiple-vulnerabilities.xml` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/dependency_check/multiple_vulnerabilities_has_multiple_findings.xml) | BSD-3-Clause | 29,042 | unchanged | 9 (unittests/tools/test_dependency_check_parser.py::test_parse_file_with_multiple_vulnerabilities_has_multiple_findings) |
| `Dependency Check Scan/real-defectdojo-version-6-5-3.xml` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/dependency_check/version-6.5.3.xml) | BSD-3-Clause | 42,959 | unchanged | 1 (unittests/tools/test_dependency_check_parser.py::test_parse_java_6_5_3) |
| `Dependency Check Scan/real-jenkins-ten-vulnerabilities.xml` | [source](https://github.com/jenkinsci/dependency-check-plugin/blob/826c7c31ac3712eeaa4788768227110786efae50/src/test/resources/org/jenkinsci/plugins/DependencyCheck/model/dependency-check-report-ten-vulnerabilities.xml) | Apache-2.0 | 46,969 | unchanged | — |
| `Gitleaks Scan/empty-real-gitleaks.json` | [source](https://github.com/gitleaks/gitleaks/blob/b58d3f102cf3a2c84cb7f923d05c25c9b1aed84b/testdata/expected/report/empty.json) | MIT | 3 | unchanged | — |
| `Gitleaks Scan/real-defectdojo-gitleaks8-many.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/gitleaks/gitleaks8_many.json) | BSD-3-Clause | 2,067 | unchanged | 3 (unittests/tools/test_gitleaks_parser.py::test_parse_file_from_version_8) |
| `Gitleaks Scan/real-gitleaks-baseline.json` | [source](https://github.com/gitleaks/gitleaks/blob/b58d3f102cf3a2c84cb7f923d05c25c9b1aed84b/testdata/baseline/baseline.json) | MIT | 1,351 | unchanged | — |
| `Gitleaks Scan/real-gitleaks-json-simple.json` | [source](https://github.com/gitleaks/gitleaks/blob/b58d3f102cf3a2c84cb7f923d05c25c9b1aed84b/testdata/expected/report/json_simple.json) | MIT | 414 | unchanged | — |
| `Gosec Scanner/real-defectdojo-many-vulns.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/gosec/many_vulns.json) | BSD-3-Clause | 7,624 | unchanged | 28 (unittests/tools/test_gosec_parser.py::test_parse_file_with_one_finding) |
| `NPM Audit v7+ Scan/real-defectdojo-issue-10801.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/npm_audit_7_plus/issue_10801.json) | BSD-3-Clause | 1,161 | unchanged | 1 (unittests/tools/test_npm_audit_7_plus_parser.py::test_npm_audit_7_plus_parser_issue_10801) |
| `NPM Audit v7+ Scan/real-defectdojo-many-vulns.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/npm_audit_7_plus/many_vulns.json) | BSD-3-Clause | 4,357 | unchanged | 6 (unittests/tools/test_npm_audit_7_plus_parser.py::test_npm_audit_7_plus_parser_with_many_vuln_has_many_findings) |
| `NPM Audit v7+ Scan/real-defectdojo-one-vuln.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/npm_audit_7_plus/one_vuln.json) | BSD-3-Clause | 1,732 | unchanged | 1 (unittests/tools/test_npm_audit_7_plus_parser.py::test_npm_audit_7_plus_parser_with_one_vuln_has_one_findings) |
| `OSV Scan/real-defectdojo-many-findings.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/osv_scanner/many_findings.json) | BSD-3-Clause | 489,543 | unchanged | 66 (unittests/tools/test_osv_scanner_parser.py::test_many_findings) |
| `OSV Scan/real-defectdojo-some-findings.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/osv_scanner/some_findings.json) | BSD-3-Clause | 3,922 | unchanged | 1 (unittests/tools/test_osv_scanner_parser.py::test_some_findings) |
| `SARIF/real-defectdojo-bash-report.sarif` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/sarif/bash-report.sarif) | BSD-3-Clause | 47,000 | unchanged | 27 (unittests/tools/test_sarif_parser.py::test_example_report_scanlift_bash) |
| `SARIF/real-defectdojo-codeql-output.sarif` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/sarif/codeQL-output.sarif) | BSD-3-Clause | 576,391 | unchanged | 72 (unittests/tools/test_sarif_parser.py::test_codeql_snippet_report) |
| `SARIF/real-defectdojo-flawfinder.sarif` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/sarif/flawfinder.sarif) | BSD-3-Clause | 60,380 | unchanged | 53 (unittests/tools/test_sarif_parser.py::test_flawfinder) |
| `SARIF/real-defectdojo-spotbugs.sarif` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/sarif/spotbugs.sarif) | BSD-3-Clause | 79,790 | unchanged | — |
| `SARIF/real-defectdojo-suppression-test-current.sarif` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/sarif/SuppressionTestCurrent.sarif) | BSD-3-Clause | 3,269 | unchanged | 4 (unittests/tools/test_sarif_parser.py::test_example_report_ms) |
| `Semgrep/real-defectdojo-semgrepowasp-benchmark-sample.sarif` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/sarif/semgrepowasp-benchmark-sample.sarif) | BSD-3-Clause | 1,748,861 | unchanged | 1768 (unittests/tools/test_sarif_parser.py::test_example_report_semgrep) |
| `Semgrep JSON Report/real-defectdojo-high-medium-low-severities.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/semgrep/high-medium-low-severities.json) | BSD-3-Clause | 4,295 | unchanged | 3 (unittests/tools/test_semgrep_parser.py::test_parse_low_medium_high_severity) |
| `Semgrep JSON Report/real-defectdojo-many-vulns.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/semgrep/many_vulns.json) | BSD-3-Clause | 62,319 | unchanged | 48 (unittests/tools/test_semgrep_parser.py::test_parse_many_vulns) |
| `Snyk Scan/real-defectdojo-all-projects-many-vulns.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/snyk/all-projects_many_vulns.json) | BSD-3-Clause | 26,725 | unchanged | 4 (unittests/tools/test_snyk_parser.py::test_snykParser_allprojects_has_many_findings) |
| `Snyk Scan/real-defectdojo-single-project-many-vulns.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/snyk/single_project_many_vulns.json) | BSD-3-Clause | 260,402 | unchanged | 41 (unittests/tools/test_snyk_parser.py::test_snykParser_single_has_many_findings) |
| `Snyk Scan/real-defectdojo-snykcontainer-issue-9270.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/snyk/snykcontainer_issue_9270.json) | BSD-3-Clause | 206,215 | unchanged | 25 (unittests/tools/test_snyk_parser.py::test_snykcontainer_issue_9270) |
| `Snyk Code Scan/empty-real-snyk-cli-sast-empty.json` | [source](https://github.com/snyk/cli/blob/22bb7c5d242cd5c7d17c2796b35fe4f85df8c72c/test/fixtures/sast/empty-sarif.json) | Apache-2.0 | 646 | unchanged; Snyk CLI's own clean run | — |
| `Snyk Code Scan/real-defectdojo-single-project-many-vulns.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/snyk_code/single_project_many_vulns.json) | BSD-3-Clause | 892,840 | unchanged | 206 (unittests/tools/test_snyk_code_parser.py::test_snykParser_single_has_many_findings) |
| `Snyk Code Scan/real-defectdojo-snykcode-issue-9270.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/snyk_code/snykcode_issue_9270.json) | BSD-3-Clause | 475,580 | unchanged | 39 (unittests/tools/test_snyk_code_parser.py::test_snykcode_issue_9270) |
| `Snyk Code Scan/real-snyk-cli-test-sarif-redacted.json` | [source](https://github.com/snyk/cli/blob/22bb7c5d242cd5c7d17c2796b35fe4f85df8c72c/test/jest/acceptance/snyk-code/fixtures/test-sarif.json) | Apache-2.0 | 130,533 | redacted copy: the `ignoredBy` name and e-mail of its two ignores replaced by REDACTED-BY-SECOPS-PARSE-13; all other bytes as published (published: 130,470 bytes, sha256 `ed159797f174…`) | — |
| `Snyk Code Scan/real-snyk-gaf-goof-ignores-redacted.json` | [source](https://github.com/snyk/go-application-framework/blob/249e22b3160c987964e561896ef481240c5229b6/pkg/local_workflows/testdata/sarif-snyk-goof-ignores.json) | Apache-2.0 | 134,772 | redacted copy: the `ignoredBy` name and e-mail of its three ignores replaced by REDACTED-BY-SECOPS-PARSE-13; all other bytes as published (published: 134,678 bytes, sha256 `34ea49ab3c00…`) | — |
| `SonarQube Scan/real-defectdojo-findings-over-api-hotspots.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/sonarqube/findings_over_api_hotspots.json) | BSD-3-Clause | 3,677 | unchanged | 4 (unittests/tools/test_sonarqube_parser.py::test_parse_json_file_from_api_with_multiple_findings_hotspots_json) |
| `SonarQube Scan/real-defectdojo-findings-over-api.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/sonarqube/findings_over_api.json) | BSD-3-Clause | 6,351 | unchanged | 5 (unittests/tools/test_sonarqube_parser.py::test_parse_json_file_from_api_with_multiple_findings_json) |
| `SonarQube Scan/real-defectdojo-sonar-6-findings.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/sonarqube/sonar-6-findings.json) | BSD-3-Clause | 16,242 | unchanged | 6 (unittests/tools/test_sonarqube_parser.py::test_detailed_parse_json_file_with_multiple_vulnerabilities_has_multiple_findings) |
| `Trivy Scan/empty-real-defectdojo-scheme-2-no-vuln.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/trivy/scheme_2_no_vuln.json) | BSD-3-Clause | 385 | unchanged | 0 (unittests/tools/test_trivy_parser.py::test_scheme_2_no_vuln) |
| `Trivy Scan/real-defectdojo-all-statuses.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/trivy/all_statuses.json) | BSD-3-Clause | 31,482 | unchanged | 8 (unittests/tools/test_trivy_parser.py::test_all_statuses) |
| `Trivy Scan/real-defectdojo-kubernetes.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/trivy/kubernetes.json) | BSD-3-Clause | 80,212 | unchanged; `trivy k8s` output before 0.42, read since PARSE-12 (until then kept under `parsers-unsupported/` to pin its refusal, organizer decision D2) | 20 (unittests/tools/test_trivy_parser.py::test_kubernetes) |
| `Trivy Scan/real-defectdojo-legacy-many-vulns.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/trivy/legacy_many_vulns.json) | BSD-3-Clause | 173,794 | unchanged | 93 (unittests/tools/test_trivy_parser.py::test_legacy_many_vulns) |
| `Trivy Scan/real-defectdojo-misconfigurations-and-secrets.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/trivy/misconfigurations_and_secrets.json) | BSD-3-Clause | 8,256 | unchanged | 5 (unittests/tools/test_trivy_parser.py::test_misconfigurations_and_secrets) |
| `Trivy Scan/real-defectdojo-scheme-2-many-vulns.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/trivy/scheme_2_many_vulns.json) | BSD-3-Clause | 15,991 | unchanged | 5 (unittests/tools/test_trivy_parser.py::test_scheme_2_many_vulns) |
| `Trufflehog Scan/real-defectdojo-v3-git-redacted.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/trufflehog/v3_git.json) | BSD-3-Clause | 2,226 | redacted copy: Raw, Redacted and every ExtraData string (account, arn, user_id) replaced by REDACTED-BY-SECOPS-PARSE-04; all other bytes as published | 3 (unittests/tools/test_trufflehog_parser.py::test_many_vulns_git_v3) |
| `Trufflehog Scan/real-defectdojo-v3-github-redacted.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/trufflehog/v3_github.json) | BSD-3-Clause | 2,682 | redacted copy: Raw, Redacted and every ExtraData string (account, arn, user_id) replaced by REDACTED-BY-SECOPS-PARSE-04; all other bytes as published | 3 (unittests/tools/test_trufflehog_parser.py::test_many_vulns_github_v3) |
| `pip-audit Scan/real-defectdojo-many-vulns-new.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/pip_audit/many_vulns_new.json) | BSD-3-Clause | 4,446 | unchanged | 7 (unittests/tools/test_pip_audit_parser.py::test_parser_many_vulns) |
| `pip-audit Scan/real-defectdojo-many-vulns.json` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/pip_audit/many_vulns.json) | BSD-3-Clause | 4,069 | unchanged | 7 (unittests/tools/test_pip_audit_parser.py::test_parser_many_vulns) |
| `../parsers-unsupported/CycloneDX SBOM/real-defectdojo-grype-extension-excerpt.xml` | [source](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/cyclonedx/grype.xml) | BSD-3-Clause | 12,948 | excerpt of `grype.xml` (430,561 bytes, sha256 `9c15d40d12e6…`; CycloneDX 1.2 with the vulnerability extension; excerpt sha256 `eb7fd70a453c…`): the first 33 of its 307 components, the first three of which carry `v:vulnerabilities` (5 of its 327 extension vulnerabilities); every byte kept is as published, cut at component boundaries; kept to pin that this shape is refused with a reason (PARSE-11, decision K2) | — |

## Trivy Kubernetes report (PARSE-12)

`trivy k8s --format json`. The only real sample found is DefectDojo's (above), in the shape Trivy wrote up to 0.41. No
public full report in the current shapes was found: Trivy's own repository holds only a list of resource ids for the
summary (`integration/testdata/fixtures/k8s/summary-ids.json.golden`). The four `Trivy Scan/*k8s*` fixtures are
therefore **synthetic**, built by hand from Trivy's structures, which were read, not copied (Apache-2.0):
`aquasecurity/trivy` `pkg/k8s/report/report.go` (`Report`, `ConsolidatedReport`, `Resource`, `consolidate`,
`CreateResource`) and `pkg/k8s/scanner/scanner.go` (one resource per image of a workload, one per manifest, `Error` on
an image that could not be scanned), and `aquasecurity/trivy-kubernetes` `pkg/trivyk8s/trivyk8s.go` (the node
collector's `NodeInfo` kind), read 2026-09-30 on `main`.

- `k8s-resources.json`: `--report all` (0.42 and later): two Deployments named `api` in two namespaces running one
  image, a clean Service, a ClusterRole and a Role (RBAC) and a `NodeInfo` node; 11 findings.
- `k8s-summary.json`: `--report summary` of the same cluster (`Findings`, consolidated, clean resources left out).
- `k8s-resource-error.json`: a resource whose image could not be pulled (`Error`), next to scanned ones.
- `empty-k8s-resources.json`: a cluster with nothing to report.

Every registry, image, digest, cluster and resource name in them is invented (`registry.example.test`,
`kind-parse12`). The check ids follow Trivy's KSV (workload and RBAC) and KCV (node) families, with shortened or
invented texts; the CVE numbers are the ones the other synthetic Trivy fixtures use.

## Snyk Code (PARSE-13)

Snyk Code's SARIF output: two DefectDojo samples (Juice Shop, no ignored results), and from Snyk's own repositories the
CLI's clean run and the two goof scans that carry ignored results (`suppressions`), the `identity` fingerprint and
`snykPolicy/v1`. The ignorers named in those two files are real people's names and work e-mail addresses, so the copies
here replace them (name and e-mail, nothing else); the parser never reads an e-mail (PARSE-13, K5).

- Read, not copied: Snyk's Go model of the output, `snyk/code-client-go` `sarif/sarif_types.go` (Apache-2.0 header,
  "(c) 2024 Snyk Limited"), and the CLI's `test-sarif-no-null-fields.json` (driver `snyk-cli`) and the go-application-framework's
  `sarif-snyk-goof-ignores.api.response.json` (the API spells the review status `state`); the tests rebuild both shapes
  in memory. Snyk's 278-result Juice Shop report (1.2 MB) was left out for size.
- `findings.json` and `empty.json` are synthetic, built by hand from that documented shape. "Jane Doe" and "John Roe" at
  `example.test` are invented.

## CycloneDX XML (PARSE-11)

CycloneDX XML for the `CycloneDX SBOM` scan type, taken 2026-09-30: DefectDojo's `log4j.xml` (the XML twin of `real-defectdojo-log4j.json`),
the CycloneDX specification's own vulnerability examples (one vulnerability each, in XML and in JSON), and a 1.2 sample this parser refuses.
Their rows are in the tables above and below; the two kinds that are not parser fixtures are explained here.

- **Twins, not fixtures.** `../parsers-twins/CycloneDX SBOM/` holds the specification's 1.5 and 1.7 pairs and its 1.6 JSON (the 1.6 XML is the
  parser fixture `real-cyclonedx-spec-valid-vulnerability-1.6.xml` above). `tests/test_parse_11_cyclonedx_xml.py` reads each XML and its JSON twin and
  asserts they give the same findings. The identity lock and the contract test read only `tests/fixtures/parsers/`, so these are not in them.
  Files are byte-for-byte copies.
- **`empty-xml.xml`** is synthetic: the XML of `empty.json` (one component, an empty `<vulnerabilities/>`), CycloneDX 1.5. Nothing is taken from another project.
- **Checked against the schema.** Every XML file named here, and `empty-xml.xml`, validates with `xmllint --schema` against the `schema/bom-1.N.xsd` of the same
  specification commit (its `spdx.xsd` import pointed at the local copy, since the schema names it by URL). The 1.2 extension excerpt is not checked: it is a 1.2 document.
- **Left out:** DefectDojo's `multiple_cwes_fabricated.xml` (written by hand for DefectDojo's tests), its `valid-vulnerability-1.4.xml` (a copy of the
  specification's 1.4 example, with its vector corrected and its `properties` left out; `log4j.xml` is the 1.4 sample here and the 1.6 example has the same
  elements) and `dd_1_15_0.xml` (the second 1.2 extension sample; `grype.xml` is the one excerpted).

| File | Source | Licence | Bytes | Changed |
|---|---|---|---|---|
| `../parsers-twins/CycloneDX SBOM/real-cyclonedx-spec-valid-vulnerability-1.5.json` | [source](https://github.com/CycloneDX/specification/blob/1ce97b2a7b8cf2429da248560d2aa671c6bce74a/tools/src/test/resources/1.5/valid-vulnerability-1.5.json) | Apache-2.0 | 17,746 | unchanged (sha256 `58fa36ac1146…`) |
| `../parsers-twins/CycloneDX SBOM/real-cyclonedx-spec-valid-vulnerability-1.5.xml` | [source](https://github.com/CycloneDX/specification/blob/1ce97b2a7b8cf2429da248560d2aa671c6bce74a/tools/src/test/resources/1.5/valid-vulnerability-1.5.xml) | Apache-2.0 | 19,794 | unchanged (sha256 `0b413f720fde…`) |
| `../parsers-twins/CycloneDX SBOM/real-cyclonedx-spec-valid-vulnerability-1.6.json` | [source](https://github.com/CycloneDX/specification/blob/1ce97b2a7b8cf2429da248560d2aa671c6bce74a/tools/src/test/resources/1.6/valid-vulnerability-1.6.json) | Apache-2.0 | 17,810 | unchanged (sha256 `056d83038e08…`) |
| `../parsers-twins/CycloneDX SBOM/real-cyclonedx-spec-valid-vulnerability-1.7.json` | [source](https://github.com/CycloneDX/specification/blob/1ce97b2a7b8cf2429da248560d2aa671c6bce74a/tools/src/test/resources/1.7/valid-vulnerability-1.7.json) | Apache-2.0 | 17,840 | unchanged (sha256 `ebbe2e6a7f83…`) |
| `../parsers-twins/CycloneDX SBOM/real-cyclonedx-spec-valid-vulnerability-1.7.xml` | [source](https://github.com/CycloneDX/specification/blob/1ce97b2a7b8cf2429da248560d2aa671c6bce74a/tools/src/test/resources/1.7/valid-vulnerability-1.7.xml) | Apache-2.0 | 19,560 | unchanged (sha256 `91b71b5c0927…`) |

## Dependency-Check evidence twins (CPE-02 part 2)

- **Synthetic, not third-party.** `../parsers-twins/Dependency Check Scan/synthetic-cpe-evidence.json` and its XML twin
  `synthetic-cpe-evidence.xml` were written for CPE-02 (2026-10-04) from Dependency-Check's documented report shapes
  (JSON `reportSchema` 1.1, XML schema 4.1). Nothing is taken from another project or from a real scan: the
  descriptions, digests and URLs are invented (hosts under `example.test` where no real repository is meant).
  `tests/test_cpe_02_dc_evidence.py` reads both and asserts they give the same findings and the same
  `scanner_evidence`. The identity lock and the contract test do not read this directory.

## Half B

GitLab SAST / Dependency Scanning / Container Scanning / Secret Detection / DAST, Checkov, KICS, Nuclei, Burp,
Tenable Nessus, OpenVAS, ZAP, Fortify (FPR and FVDL). Collected by ea, 2026-09-29.

- **DefectDojo** `unittests/scans/`, commit `8b12d80ae30904fed44f5a84ff71f28da14bebaf` (master, 2026-09-28). BSD-3-Clause; licence text at the end of this file. Files are
  byte-for-byte copies unless the row says otherwise.
- **GitLab secrets analyzer** (`gitlab-org/security-products/analyzers/secrets`), commit `ffab07b6861cfc64066951709df24bb209b3013e` (2026-09-11). MIT;
  text below. Used because DefectDojo's GitLab Secret Detection samples hold at most 3 findings.
- Not taken: DefectDojo's `kics/findings_with_null_fields.json` (hand-made for DefectDojo's tests, no KICS run
  counters; our KICS parser rejects it by design) and the full GitLab QA report (it carries the analyzer's test
  private keys and tokens in `raw_source_code_extract`).

| File | Source | Licence | Taken | Changes |
|---|---|---|---|---|
| `Burp Scan/real-defectdojo-seven-findings.xml` | [burp/seven_findings.xml](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/burp/seven_findings.xml) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `2a0b7a060ccb…`) |
| `Checkov Scan/empty-real-defectdojo-checkov-report-0-vuln.json` | [checkov/checkov-report-0-vuln.json](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/checkov/checkov-report-0-vuln.json) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `1775f3653af1…`); clean run |
| `Checkov Scan/real-defectdojo-checkov-report-multiple-check-type.json` | [checkov/checkov-report-multiple-check_type.json](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/checkov/checkov-report-multiple-check_type.json) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `db5a97cfa2e4…`) |
| `Checkov Scan/real-defectdojo-checkov-report-severity.json` | [checkov/checkov-report-severity.json](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/checkov/checkov-report-severity.json) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `d4d163bc4119…`) |
| `Fortify Scan/real-defectdojo-audit.fvdl` | [fortify/audit.fvdl](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/fortify/audit.fvdl) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `6b1497124f3b…`); 1.0 MB, whole file |
| `Fortify Scan/real-defectdojo-hello-world.fpr` | [fortify/hello_world.fpr](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/fortify/hello_world.fpr) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `3b2bef61980a…`); FPR (zip) |
| `GitLab Container Scan/real-defectdojo-gl-container-scanning-report-5-vuln-v15.json` | [gitlab_container_scan/gl-container-scanning-report-5-vuln_v15.json](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/gitlab_container_scan/gl-container-scanning-report-5-vuln_v15.json) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `e546f0b60149…`) |
| `GitLab DAST Report/real-defectdojo-gitlab-dast-many-vul-v15.json` | [gitlab_dast/gitlab_dast_many_vul_v15.json](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/gitlab_dast/gitlab_dast_many_vul_v15.json) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `e5287d5823b1…`) |
| `GitLab Dependency Scanning Report/real-defectdojo-gl-dependency-scanning-report-many-vuln-v15.json` | [gitlab_dep_scan/gl-dependency-scanning-report-many-vuln_v15.json](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/gitlab_dep_scan/gl-dependency-scanning-report-many-vuln_v15.json) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `33a20d169b98…`) |
| `GitLab SAST Report/real-defectdojo-gl-sast-report-confidence-v15.json` | [gitlab_sast/gl-sast-report-confidence_v15.json](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/gitlab_sast/gl-sast-report-confidence_v15.json) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `42b63478f595…`) |
| `GitLab Secret Detection Report/empty-real-defectdojo-gitlab-secret-detection-report-0-vuln.json` | [gitlab_secret_detection_report/gitlab_secret_detection_report_0_vuln.json](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/gitlab_secret_detection_report/gitlab_secret_detection_report_0_vuln.json) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `0648db0b4715…`); clean run |
| `GitLab Secret Detection Report/real-defectdojo-gitlab-secret-detection-report-3-vuln-v15.json` | [gitlab_secret_detection_report/gitlab_secret_detection_report_3_vuln_v15.json](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/gitlab_secret_detection_report/gitlab_secret_detection_report_3_vuln_v15.json) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `9c10507a47ba…`) |
| `KICS Scan/empty-real-defectdojo-no-findings.json` | [kics/no_findings.json](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/kics/no_findings.json) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `2109cdefb9c4…`); clean run |
| `KICS Scan/real-defectdojo-many-findings.json` | [kics/many_findings.json](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/kics/many_findings.json) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `6cc97558df6d…`) |
| `Nuclei Scan/real-defectdojo-many-findings.json` | [nuclei/many_findings.json](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/nuclei/many_findings.json) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `f46e7a9c85a9…`) |
| `Nuclei Scan/real-defectdojo-multiple-v3.json` | [nuclei/multiple_v3.json](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/nuclei/multiple_v3.json) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `5a42270fb6c8…`) |
| `OpenVAS Parser/empty-real-defectdojo-no-vuln.xml` | [openvas/no_vuln.xml](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/openvas/no_vuln.xml) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `b966f8f2159c…`); clean run |
| `OpenVAS Parser/real-defectdojo-many-vuln.xml` | [openvas/many_vuln.xml](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/openvas/many_vuln.xml) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `135edfa30a4e…`) |
| `Tenable Scan/real-defectdojo-nessus-many-vuln.xml` | [tenable/nessus/nessus_many_vuln.xml](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/tenable/nessus/nessus_many_vuln.xml) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `9c832e248c0c…`) |
| `Tenable Scan/real-defectdojo-nessus-with-cvssv3.nessus` | [tenable/nessus/nessus_with_cvssv3.nessus](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/tenable/nessus/nessus_with_cvssv3.nessus) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `ffe0306a4ec2…`); 1.49 MB, whole file |
| `ZAP Scan/empty-real-defectdojo-empty-2.9.0.xml` | [zap/empty_2.9.0.xml](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/zap/empty_2.9.0.xml) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `ddcfe5c73ee6…`); clean run |
| `ZAP Scan/real-defectdojo-dvwa-baseline-dojo.xml` | [zap/dvwa_baseline_dojo.xml](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/zap/dvwa_baseline_dojo.xml) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `9b4bbe096dd1…`) |
| `ZAP Scan/real-defectdojo-zap-2.16.1-with-req-resp.xml` | [zap/zap_2.16.1_with_req_resp.xml](https://github.com/DefectDojo/django-DefectDojo/blob/8b12d80ae30904fed44f5a84ff71f28da14bebaf/unittests/scans/zap/zap_2.16.1_with_req_resp.xml) | BSD-3-Clause | 2026-09-29 | unchanged (sha256 `7103a8aeb233…`) |
| `GitLab Secret Detection Report/real-gitlab-secrets-analyzer-qa-excerpt.json` | [qa/expect/secrets/gl-secret-detection-report.json](https://gitlab.com/gitlab-org/security-products/analyzers/secrets/-/blob/ffab07b6861cfc64066951709df24bb209b3013e/qa/expect/secrets/gl-secret-detection-report.json) (GitLab secrets analyzer) | MIT | 2026-09-29 | **excerpt, redacted**: 8 of 123 vulnerabilities, `scan.observability` dropped, every `raw_source_code_extract` replaced (the analyzer's test secrets are not committed); `:AUTO_SKIP:` are GitLab's QA placeholders, left as they were |

## Reports made by running the tools (PARSE-08, part 2)

Gosec `#nosec`, Semgrep JSON `is_ignored` and Checkov `skipped_checks` are results the tool itself suppressed. No
public sample report holds one (checked 2026-09-30): DefectDojo's `unittests/scans/gosec`, `semgrep` and `checkov` at
the commit above have none (every Semgrep result reads `is_ignored` false or absent, every Checkov `skipped` is 0, the
only Gosec report has no `nosec`), and neither the `securego/gosec` v2.29.0 nor the `bridgecrewio/checkov` 3.3.21
test resources hold a report of that tool with a suppressed result. So these four are the tool's own output from a
real run, made 2026-09-30 on the few lines of source below, which were written for this and contain nothing from
another project. They are named `run-…`, not `real-…`: the `real-` rules (a golden summary, a DefectDojo
comparison, a row in the table above) are for other people's reports. `tests/test_parse_08_part2.py` holds the
parsers to them.

| File | Tool (licence) | Command | Changed |
|---|---|---|---|
| `Gosec Scanner/run-gosec-2.29.0-track-suppressions-exclude.json` (sha256 `b625ff386af7…`) | gosec built from the `v2.29.0` tag (Apache-2.0) | `gosec -track-suppressions -exclude=G104 -fmt=json -out=report.json ./...` | the checkout's absolute path replaced by `/src/reports` |
| `Gosec Scanner/run-gosec-2.29.0-show-ignored.json` (sha256 `5fc0a51d2f25…`) | the same gosec | `gosec -show-ignored -fmt=json -out=report.json ./...` | the same path replacement |
| `Semgrep JSON Report/run-semgrep-1.95.0-disable-nosem.json` (sha256 `525b97037cc7…`) | Semgrep 1.95.0 from PyPI (engine LGPL-2.1; the report holds only our own rule and code) | `semgrep scan --metrics=off --disable-version-check --disable-nosem --config rule.yml --json --output out.json .` | unchanged |
| `Checkov Scan/run-checkov-3.3.21-skipped-checks.json` (sha256 `eeda90d5ce2e…`) | Checkov 3.3.21 from PyPI (Apache-2.0) | `checkov -d . --framework terraform dockerfile --check CKV_AWS_18,CKV_AWS_21,CKV_AWS_24,CKV_AWS_145,CKV_DOCKER_2,CKV_DOCKER_3 -o json --skip-download` | the checkout's absolute path in `file_abs_path` replaced by `/builds/example/infra`; `--check` keeps the report small |

The Gosec text in the reports (rule names, CWE links) is gosec's, and the Checkov text (check names, guideline links) is
Checkov's; both tools are Apache-2.0 (licence text: [LICENSE-Apache-2.0.txt](LICENSE-Apache-2.0.txt)). gosec was built
with `go install -ldflags "-X main.Version=2.29.0 -X main.GitTag=v2.29.0" github.com/securego/gosec/v2/cmd/gosec@v2.29.0`,
the flags its release build uses, so `GosecVersion` reads `2.29.0`. `-show-ignored` without `-track-suppressions` writes
`nosec: true` and no `suppressions`; `-track-suppressions` writes `suppressions` and leaves `nosec` false; the default
leaves the issues out (checked in the same sample: 5 issues instead of 8).

Semgrep 1.95.0 with `--disable-nosem` is the only mode that puts `is_ignored: true` into `--json`: the default
`--json` leaves `nosemgrep` matches out (both 1.95.0 and 1.178.0), and 1.178.0 with `--disable-nosem` keeps them but
writes no `is_ignored`. The four results' fingerprints end in `_0` to `_3`; removing the comment on line 9 and running
again gave that match the same `_1`.

**gosec** (`/src/reports`, Go module `example.invalid/reports`, `go 1.22`):

```go
// go.mod
module example.invalid/reports

go 1.22

// main.go
package main

import "database/sql"

func main() {
	var db *sql.DB
	lookup(db, "admin")
	_, _ = readTemplate("welcome.tmpl")
	_, _ = readAttachment("upload.bin")
	_ = fingerprint([]byte("x"))
	cleanup("/var/tmp/report.lock")
	_ = apiPassword
}

// store.go
package main

import (
	"crypto/md5"
	"database/sql"
	"fmt"
	"os"
)

const apiPassword = "hunter2-not-a-real-secret"

func lookup(db *sql.DB, name string) {
	q := fmt.Sprintf("SELECT id FROM users WHERE name = '%s'", name)
	db.Query(q)
}

func readTemplate(name string) ([]byte, error) {
	// #nosec G304 -- name is picked from a fixed list of template names
	return os.ReadFile(name)
}

func readAttachment(name string) ([]byte, error) {
	return os.ReadFile(name)
}

func fingerprint(data []byte) [16]byte {
	return md5.Sum(data) // #nosec
}

func cleanup(path string) {
	os.Remove(path) // #nosec G104 -- best effort, the file may already be gone
}
```

**Semgrep** (`rule.yml`, and `src/app/jobs.py`):

```yaml
rules:
  - id: secops.subprocess-shell-true
    languages: [python]
    severity: ERROR
    message: subprocess call with shell=True runs its argument through the shell.
    metadata:
      cwe:
        - "CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')"
      confidence: HIGH
      category: security
    pattern: subprocess.call(..., shell=True, ...)
```

```python
import subprocess


def run_report(name):
    subprocess.call("report " + name, shell=True)


def run_cleanup(name):
    subprocess.call("cleanup " + name, shell=True)  # nosemgrep: secops.subprocess-shell-true


def run_archive(name):
    # nosemgrep
    subprocess.call("archive " + name, shell=True)


def run_unrelated(name):
    subprocess.call("sync " + name, shell=True)  # nosemgrep: some.other-rule
```

**Checkov** (`/storage/main.tf`, `/network/sg.tf`, `/app/Dockerfile`):

```hcl
# storage/main.tf
resource "aws_s3_bucket" "data" {
  bucket = "example-invalid-data"
  #checkov:skip=CKV_AWS_18:Access logging is handled by the central log account
  #checkov:skip=CKV_AWS_21
}

resource "aws_s3_bucket" "logs" {
  bucket = "example-invalid-logs"
}

# network/sg.tf
resource "aws_security_group" "bastion" {
  name        = "bastion"
  description = "SSH bastion"

  ingress {
    description = "ssh from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
```

```dockerfile
# app/Dockerfile
FROM alpine:3.20
#checkov:skip=CKV_DOCKER_2:Healthcheck is provided by the orchestrator
RUN apk add curl
RUN apk add git
```

## Trivy Kubernetes reports from a real cluster (PARSE-12-F1)

Real `trivy k8s` output, made 2026-10-16 on a throwaway `kind` cluster that existed for a few minutes and held no
credential: the images are public (nginx, redis, CoreDNS and the images `kind` itself runs) plus one local image built for this, and the "secrets" are made-up values (`AKIAQWER...`,
`ghp_Q1w2...`) that no service ever issued. Trivy 0.74.0 (Apache-2.0, the version `scan-runner/Dockerfile` pins), `kind`
v0.30.0 (Apache-2.0), node image `kindest/node:v1.34.0`. `trivy k8s` is not part of the scan runner (`runner.py` has no
such call), so the scanners are `trivy k8s`'s own defaults. They are named `run-…`, not `real-…`, for the reason in
the section above. `tests/test_parse_12_f1_real_kind.py` holds the parser to them.

| File | Command | Changed |
|---|---|---|
| `Trivy Scan/run-trivy-0.74.0-kind-k8s.json` (sha256 `cea2d7a98dbb…`) | `trivy k8s --report all --format json --scanners vuln,misconfig,secret,rbac kind-parse12` | trimmed: 21 of 252 resources (the workloads `demo/leaky` and `demo/cache`, CoreDNS, the API server pod, a Role and a ClusterRole, and every `Cluster`, `ControlPlaneComponents`, `NodeComponents` and `NodeInfo` resource); at most 2 vulnerabilities, 3 packages and 2 misconfigurations per result; `Code` excerpts, `Layer` and the image config dropped |
| `Trivy Scan/run-trivy-0.74.0-kind-k8s-skip-images.json` (sha256 `7fa0a25c9cd4…`) | the same with `--skip-images`, after adding a ConfigMap and a Deployment whose manifest holds the made-up secrets | trimmed the same way: 15 of 245 resources |

The fake secrets: a Dockerfile `RUN printf` wrote `AWS_ACCESS_KEY_ID=…` and `AWS_SECRET_ACCESS_KEY=…` to
`/srv-fake.env` and a `ghp_…` token to `/root/fake-token.txt` (`FROM alpine:3.20`); the ConfigMap `leaky-cm` has an
`aws_key` and a `token` entry, and the Deployment `envleak` has both as container `env` values.

## DefectDojo licence (BSD-3-Clause)

### Copyright (c) 2015-2023 DefectDojo, Inc. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## Gitleaks licence (MIT)

MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## GitLab secrets analyzer licence (MIT)

Copyright GitLab Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
