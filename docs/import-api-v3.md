# Import API v3

`POST /api/v3/import-scan/` uploads one scan report. `POST /api/v3/import-scan/preflight/` shows where an upload with
the same fields would land, without writing anything.

**Token.** Both need an API token with the `import` scope. An admin or security admin creates it under
**Integrations › API tokens**; the token is shown once. A token acts on the projects chosen for it (a project,
a Product, which also covers projects an import creates in it, or all projects); an import into any other project
is refused with `403 {"detail": "Token is not scoped to this project."}`, whether that project exists or not.
Send it as `Authorization: Token <token>`,
`Authorization: Bearer <token>` or `X-API-Key: <token>`. Keep it in a secret CI variable; the examples below read
it from `SECOPS_API_TOKEN`, and the dashboard address from `SECOPS_URL`.

**Machine-readable contract.** `GET /api/v3/openapi.json` is this API as OpenAPI 3.1, generated from the code that
enforces it. It needs a signed-in session or any valid API token (any scope).

**For a coding agent.** Step 4 of **CI integration** has a Markdown file that tells an AI coding agent how to use this
API for one repository, with your names, ids and scan stream and without the token. The
[generic version](/docs/en/agents/secops-agent.html), with example names and no ids, is in the user guide.

## Fields

Multipart form. Every field not listed here is rejected with **400**, naming the closest valid field.

| Field | Required | Meaning |
|---|---|---|
| `product_name` | yes | The **Product** (portfolio), e.g. `northwind`. Must already exist — v3 never creates one (**422**, with similar names; a token scoped to projects is offered only the Products those projects belong to). |
| `project_name` | yes | The **Project**, e.g. `northwind-billing-api`. Created under the Product if missing. If it belongs to another Product: **409** — move it in the UI, then re-run. |
| `environment` | yes | The **Environment**, e.g. `Tag Release`. Free text; created if missing. A name that looks like a typo of an existing one is accepted with a warning. |
| `scan_type` | yes | A scanner from the catalog (below). Case, spaces, `-` and `_` do not matter: `TrivyScan` = `Trivy Scan`. Unknown: **422**. |
| `test_title` | yes | Names the scan within the Environment, e.g. `Trivy Container Scan`. Part of the stream identity. |
| `service` | yes | The component, e.g. `billing-api`. Part of the stream identity. |
| `close_old_findings` | yes | `true` or `false`. `true` closes findings of this stream that the report no longer contains. Anything else: **422**. |
| `file` | yes | The report. Optional in the preflight, which reads it only to count DAST routing (see Preflight). |
| `visited_urls` | no | A file upload: the URLs a DAST scan visited, one a line. Read only when DAST routing applies; lets a routed Project close only what was visited (see Closing with visit evidence). |
| `content_index` | no | A file upload: the file lists of the artifacts the scanned build used, for the advisory content check. JSON Lines, plain or gzipped. Read only for the findings this upload reports (see Content index). |
| `build_id` | no | A positive integer run number, e.g. `$CI_PIPELINE_ID`. Orders same-day runs. Anything else: **422**. |
| `commit_hash` | no | 7–64 hex characters. With `build_id`, lets a retried upload be recognised (see Idempotency). |
| `branch_tag` | no | Recorded only. Branches do **not** separate streams; use a different `environment` for that. |
| `repository_url` | no | The repository's web address. The Environment has no address: it is stored. The same repository: nothing happens. A different repository: the Environment keeps its address and the new one is recorded as a proposal for the Project's owner to accept or dismiss on the project page (a warning says so). Not http(s) (an SSH remote): ignored, with a warning. Credentials (`user:password@`), a query string and a fragment are removed before anything is stored or recorded, with a warning that never repeats them. The CI generator's jobs send it without credentials. |
| `scan_scope` | Trivy with `close_old_findings=true` | The scanners this run enabled, as in `trivy --scanners`: `vuln`, `secret`, `license`, `misconfig`, `rbac` (e.g. `vuln,secret`; `trivy k8s`: `vuln,misconfig,secret,rbac`). Only findings of these classes are closed; `rbac` closes misconfigurations. A Trivy report does not show which scanners ran, so v3 does not guess: missing or unknown values are **422**. Any other scanner: **422** if sent. |
| `do_not_reactivate` | no | `true` keeps closed findings closed even if the report contains them again. Default `false`. |
| `minimum_severity` | no | `info`, `low`, `medium`, `high`, `critical`. Lower findings are not stored but still count as seen (they are not closed). |
| `version`, `tags` | no | Informational; `tags` is comma separated. |
| `source_root` | no | An absolute directory, e.g. `$CI_PROJECT_DIR`: the checkout the scanner ran in. Removed from the start of the report's source file paths, on whole path segments, for the scanners that read them (`Gosec Scanner`, `Bandit Scan`, `Semgrep JSON Report`, `SonarQube Scan`, every SARIF scanner, `Snyk Code Scan`); for another scanner it changes nothing and a warning says so. A relative path is kept; an absolute path outside the directory is kept and counted in `diagnostics`. Not absolute, a `.` or `..` segment, a control character, over 1024 characters or the filesystem root: **422**. |
| `scanner_version` | no | The scanner's own version, e.g. `0.74.0` (`trivy --version` prints it; `trivy version --format json` too). Stored as the scan's scanner version when the report names none (Trivy's JSON does not), and shown in the scan report. A version the report itself carries always wins. Letters, digits and `. _ + - ~ :`, at most 50 characters; anything else is refused with **422** (`field`: `scanner_version`). |

**Field lengths.** A value longer than its limit is refused with **422** (`field` names it; the answer states the limit, never the value), before anything is written: `product_name`, `project_name` and `environment` 255 characters, `test_title` 500, `service` 200, `branch_tag` and `build_id` 150, `version` 100, `repository_url` 500 (measured after credentials, query and fragment are removed).

**Stream identity** = Environment + scanner + `test_title` + `service`. A finding is only ever closed by a later upload
to the same stream. Change any of these four and you start a new stream; the old stream's open findings are then
never closed. Run the preflight before changing a CI template.

### Scanners (`scan_type`)

The list is closed. These are built in; an admin can add more under **Settings › Parsers › Scanner catalog**.

| `scan_type` | Also accepted | Closes findings |
|---|---|---|
| `Trivy Scan` | | yes, the classes named in `scan_scope`; a `trivy k8s` report only when Trivy scanned every resource, and its summary report never (see below) |
| `Dependency Check Scan` | | yes |
| `Fortify Scan` | `Fortify`, `Fortify (FPR)` | yes |
| `Semgrep` | `Semgrep Scan`, `Semgrep SARIF` | yes |
| `Snyk Scan` | | yes |
| `ZAP Scan` | | yes |
| `CycloneDX SBOM` | | yes, when the BOM has a `vulnerabilities` section (an empty one is a clean scan). JSON or XML, 1.4 or later |
| `OSV Scan` | `OSV-Scanner` | yes |
| `Gitleaks Scan` | | only when the report has findings |
| `Trufflehog Scan` | | never |
| `Semgrep JSON Report` | | yes, unless Semgrep reports an error-level error |
| `Bandit Scan` | | yes, unless Bandit lists a file it could not scan |
| `Gosec Scanner` | | yes, unless a package failed to build (`Golang errors`) |
| `SonarQube Scan` | `SonarQube Scan detailed` | sonar-report JSON: yes. Web API export: only a single-page file that holds both `issues` and `hotspots` |
| `Anchore Grype` | | yes, when the report has grype's `descriptor` |
| `NPM Audit v7+ Scan` | | yes, when the report has npm's `metadata` summary |
| `pip-audit Scan` | | yes, when at least one dependency was audited |
| `GitLab SAST Report` | | yes, when `scan.status` is `success` |
| `GitLab Dependency Scanning Report` | | yes, when `scan.status` is `success` |
| `GitLab Container Scan` | | yes, when `scan.status` is `success` |
| `GitLab Secret Detection Report` | | yes, when `scan.status` is `success` |
| `GitLab DAST Report` | | yes, when `scan.status` is `success` |
| `Checkov Scan` | | yes, unless Checkov reports files it could not parse or evaluated nothing |
| `KICS Scan` | | yes, unless KICS scanned no file or lists failed files or queries |
| `Nuclei Scan` | | never: Nuclei output has no run record |
| `Burp Scan` | | never: the XML export holds the issues selected for export, not a whole scan |
| `Tenable Scan` | | yes, when every host has `HOST_END` |
| `OpenVAS Parser` | `OpenVAS Parser v2` | yes, when `scan_run_status` is `Done` |
| `Snyk Code Scan` | | yes, unless Snyk Code could not parse some files (`FAILED_PARSING` in the run's coverage) or analysed none |

`scan_type=SARIF` takes the scanner from the file: every run's `tool.driver.name` must belong to one registered
scanner. A file with runs from different tools is refused (upload one file per tool); an unregistered driver is
refused with instructions for the admin. Naming a SARIF scanner directly (`scan_type=Semgrep`) requires the file's
driver to match it.

`CycloneDX SBOM` reads CycloneDX **JSON or XML, version 1.4 or later**. The two formats give the same findings with the
same identities, so a stream can change from one to the other without re-creating or closing anything. Only the BOM's
`vulnerabilities` section is imported, and every `affects` target of a vulnerability is a finding of its own; a BOM without
that section is an inventory and closes nothing. XML must be a `<bom>` in a CycloneDX namespace
(`http://cyclonedx.org/schema/bom/1.N`); CycloneDX 1.2/1.3 XML, which carries its vulnerabilities in the
`http://cyclonedx.org/schema/ext/vulnerability/1.0` extension, is refused (**422**: export CycloneDX 1.4 or later).

`SonarQube Scan` reads JSON only: a saved `/api/issues/search` and/or `/api/hotspots/search` response, or the
sonar-report (`--save-report-json`) export. It imports open VULNERABILITY issues and open security hotspots; BUG and
CODE_SMELL issues, resolved issues and reviewed hotspots are skipped and counted in `diagnostics`. Every open issue
is its own finding, so `SonarQube Scan detailed` (DefectDojo's name for that) is the same scanner.

`Gosec Scanner` stores the file paths gosec writes, and gosec writes absolute ones (the checkout directory of the
machine that ran it). A finding's identity includes its path, so send the checkout directory as `source_root` (in
GitLab CI, `$CI_PROJECT_DIR`), run gosec from a fixed directory, or make the paths repository-relative before
uploading; otherwise a changed build directory re-creates every finding. `source_root` gives the same paths, and so
the same findings, as stripping the directory before the upload, and a report already made relative is read the same
with or without it.
The CI generator's Gosec jobs do this: they upload the report as gosec wrote it and send the CI system's checkout
directory (`$CI_PROJECT_DIR`, `$GITHUB_WORKSPACE`, `$BUILD_SOURCESDIRECTORY`, `$WORKSPACE`, or the container's working
directory when the job runs gosec in a container) as `source_root`. A pipeline generated before this change rewrote
the report with `sed` instead; it keeps working, and its first upload after regenerating counts as a new run (see
Idempotency) with the same findings.

`Snyk Code Scan` reads `snyk code test --sarif` output. Every run's `tool.driver.name` must be `SnykCode`; a SARIF file
with that driver sent as `scan_type=SARIF` goes to this scanner, SARIF from another tool is refused (**422**), and Snyk
Code output sent as `Snyk Scan` (Snyk Open Source) is refused too. Severity is the SARIF `level` (`error` High, `warning`
Medium, `note` Low); Snyk's priority score, its factors and the data-flow length are in the description. A finding is
Snyk's own id (`identity`, else `snyk/asset/finding/v1`, else fingerprint `0`), not its line, so a moved line is the same
finding. A result Snyk reports as ignored (`--include-ignores`) carries its suppression and imports as a **false positive**
(see "SARIF `suppressions`" below): the ignore's category, expiry and the name of who ignored it are in the reason, the
e-mail is never stored. A report in which Snyk could not parse some files is read, but closes nothing.

`Tenable Scan` reads the `.nessus` XML export and `OpenVAS Parser` the Greenbone XML report; neither reads the
tool's CSV export. `Nuclei Scan` reads JSON Lines (`-jsonl`) or the JSON array export (`-json-export`); an empty
file is Nuclei's clean run and is accepted, but closes nothing. `Burp Scan` reads Burp's "Report issues" XML export.

A few identities, as the scanner catalog stores them (`unique_id_from_tool`):

- `Snyk Scan`: `<Snyk id>|<package>@<version>|<target file>`. One Snyk advisory in two projects, or in two
  versions of a package, is two findings; the same package reached by several dependency paths is one.
- `CycloneDX SBOM` (JSON and XML alike): `<vulnerability id>|<component>@<version>`, one finding per affected component. `cve` holds a
  CVE id only (from the vulnerability id, or from its `references` when the id is an OSS Index UUID or a GHSA).
- `Snyk Code Scan`: `snyk-identity:<id>`, `snyk-asset:<id>` or `fp0:<fingerprint>`, the first of the three (in that order)
  Snyk wrote for the result; `loc:<rule>|<file>|<line>` when it wrote none. Only that last form follows the line. Two results on one
  line with one fingerprint are one finding.
- SARIF (`SARIF`, `Semgrep`): a result without its own `level` takes its rule's `defaultConfiguration.level`, as the
  SARIF standard says; results of `kind` `pass` or `notApplicable` are not findings.

**Custom scanners.** A scanner that is not built in can be added from one of its reports with the parser builder
(**Settings › Parsers › Create Custom Parser**, for admins and the security team; see
`docs/custom-parsers.md`). Activating it creates its catalog entry, so `scan_type=<parser name>`, or an alias given
there, imports at once through v3 and v2 alike, and the preflight resolves it. A custom parser never closes findings,
whatever `close_old_findings` and `scan_scope` say: it cannot tell a finished run from a partial one. A format a
definition cannot read (an archive such as Fortify's FPR, a binary report, findings spread over cross-referenced
tables) needs a parser written in code; the builder exports a request for one, which carries the report's structure
and never the report.

### Trivy Kubernetes reports (`trivy k8s`)

`Trivy Scan` also reads `trivy k8s --format json`, the report of a whole cluster, in the three shapes Trivy writes:
`Resources` (0.42 and later, `--report all`, the default), `Findings` (`--report summary`) and, up to 0.41,
`Vulnerabilities` and `Misconfigurations`. Vulnerabilities, secrets and misconfigurations are read as in an image report;
RBAC findings (Roles, ClusterRoles) and the node checks (`NodeInfo`) are misconfigurations.

- **Where findings go.** One Project per cluster, e.g. `platform-<cluster>`, with the cluster name as `environment`.
  Every finding names its resource: `file_path` is `<namespace>/<kind>/<name>` (`<kind>/<name>` for a cluster-scoped
  resource such as a ClusterRole or a node), and the tags add `k8s`, `k8s-namespace:<namespace>` and
  `k8s-kind:<kind>`, so a namespace can be filtered. The description names the cluster, the scanned target (the image,
  or the file in it) and the image digest. Sending each namespace to its own application's Project is not available
  yet.
- **Identity.** `k8s|<namespace>/<kind>/<name>|` followed by what identifies the finding on the resource: the image
  report's identity for a vulnerability or a secret (the image without its tag, so a new tag of the same image is the
  same finding), the check id for a misconfiguration of the resource's manifest. An image that two workloads run gives
  each workload its own finding. The cluster name is not part of it: the Environment already is the cluster, and a
  renamed kube context does not re-create every finding. One check that fails in two containers of one workload is
  one finding.
- **Closing.** Only a `--report all` report of a run in which Trivy scanned every resource closes findings. A resource
  it could not scan (`Error`, e.g. an image it could not pull) makes the upload close nothing; `diagnostics` names up
  to five of them. The summary report leaves out every resource it found nothing in, so it is read and never closes
  anything. A report that lists no resource closes nothing either. What it may close is the `scan_scope` you send;
  API v2, which has no such requirement, reads the report itself, and then a cluster report claims vulnerabilities
  only when a resource has an image result (a `--skip-images` run closes none).
- **Its own stream.** Give the cluster scan its own `test_title` (and `service`): an image report and a cluster
  report identify the same vulnerability differently, so in one stream each would close the other's findings. Send
  `scan_scope` as the run's `--scanners`: `vuln,misconfig,secret,rbac` for Trivy's default.
- **Names that change.** Trivy skips the Pods, ReplicaSets and Jobs a workload owns, so findings stay on the
  workload's stable name. `--include-kinds` or `--exclude-kinds` switch that off: the generated names of Pods and
  ReplicaSets then change with every rollout, and their findings are closed and re-created each time. Narrow a scan
  with `--include-namespaces` or `--exclude-namespaces` instead.
- **Size.** A large cluster's report can be hundreds of MB, and the import reads a report whole, up to
  `SCAN_IMPORT_MAX_BYTES`. Split such a cluster by namespace, one `service` per part.

A GitLab CI sketch: the scan job reads the cluster through a kubeconfig for a read-only service account, kept in a
masked, protected CI/CD variable of type File named `KUBECONFIG`; only the upload job sees the API token. There is no
generated recipe for `trivy k8s`.

```yaml
secops-trivy-k8s-scan:
  stage: test
  image:
    name: 'aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969'
    entrypoint: [""]
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    # --report all is the default; a summary report closes nothing. Keep --scanners and scan_scope the same.
    - trivy k8s --scanners vuln,misconfig,secret,rbac --report all --format json --output trivy-k8s.json
  artifacts:
    expire_in: 1 day
    paths:
      - 'trivy-k8s.json'

secops-trivy-k8s-upload:
  stage: test
  image:
    name: 'curlimages/curl:8.22.0@sha256:58adaa4e8dca9c988bae2aba4ab3434a0bb2da16bbe3f92dec39ec7785166777'
    entrypoint: [""]
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  needs:
    - job: secops-trivy-k8s-scan
      artifacts: true
  script:
    - |
      set -eu
      : "${SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to an API token with the import scope.}"
      printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
        --form-string 'product_name=platform' \
        --form-string 'project_name=platform-prod-eu' \
        --form-string 'environment=prod-eu' \
        --form-string 'scan_type=Trivy Scan' \
        --form-string 'test_title=Trivy Kubernetes Scan' \
        --form-string 'service=prod-eu' \
        --form-string 'close_old_findings=true' \
        --form-string 'scan_scope=vuln,misconfig,secret,rbac' \
        --form-string "build_id=${CI_PIPELINE_ID}" \
        --form-string "commit_hash=${CI_COMMIT_SHA}" \
        -F 'file=@trivy-k8s.json' \
        "${SECOPS_URL%/}/api/v3/import-scan/"
```

Before the first upload, send the same fields to the preflight (see Upload from any shell): `would_create.stream`
should be `true` only for a genuinely new stream.

### Known limitations

These inputs are refused or read partly on purpose; each is a candidate for later work.

| Input | What happens |
|---|---|
| `trivy k8s --format json` (cluster report) | Read (PARSE-12), in all three shapes; see Trivy Kubernetes reports above. The summary report (`--report summary`) and a report with a resource Trivy could not scan close nothing. A cluster report without `ClusterName`, which Trivy always writes, is refused (**422**). |
| Trivy `Status` (`not_affected`, `fixed`, `will_not_fix`, …) | Not read: every vulnerability in the report is imported as open. |
| Trivy before 0.20 writing `null` for a clean run | Refused (**422**). |
| Gitleaks 7 reports (`rule`, `offender`, …) | Refused (**422**); only Gitleaks 8 JSON is read. |
| CycloneDX 1.2/1.3 XML (vulnerabilities in the `ext/vulnerability` extension) | Refused (**422**, "CycloneDX 1.2/1.3 vulnerability extension is not read; export CycloneDX 1.4 or later"). |
| CycloneDX `analysis` (VEX), components nested in components, `metadata/component` | Not read, in JSON and XML alike: a vulnerability the BOM marks `not_affected` is imported as open, and one that names a nested component has no component. |
| SARIF `suppressions` | Read (PARSE-08). A result with an accepted suppression (`inSource` or `external`, status `accepted` or none) is imported as a **false positive**, by "Scanner suppression", with the tool, kind, status and justification as its reason; a later report without the suppression reopens it. A person's false positive or risk acceptance is never changed, and a finding a person reopened is not closed again. A finding that close-old had closed as mitigated and that arrives suppressed ends as a false positive and counts as `untouched`, not `reactivated`: it did not come back. `underReview`, `rejected` or an unknown status: imported as open, with a `suppression:*` tag. The import's `diagnostics` counts them. |
| Gosec `#nosec`, Semgrep JSON `is_ignored`, Checkov `skipped_checks` | Read (PARSE-08, part 2), by the same rule as the SARIF row above: the result is imported as a **false positive** with the tool, kind and the developer's reason (Checkov's `suppress_comment`, gosec's `justification`), and reopens when a later report no longer carries the suppression; identities are unchanged. Only what the tool writes can be read. **Checkov** writes `skipped_checks` by default (not with `--quiet`). **gosec** lists a suppressed issue only with `-track-suppressions` (2.9.4 and later; `-show-ignored` alone writes `nosec: true` and no reason); its default output leaves it out. **Semgrep**'s default `--json` leaves `nosemgrep` matches out; `--disable-nosem` keeps them and Semgrep 1.95.0 marks them `is_ignored: true`, but 1.178.0 writes no such field, so upload Semgrep's SARIF (`scan_type=Semgrep`) to have them read. A report that leaves the results out does not suppress them: a finding that was open is closed as mitigated by close-old, as before. The import's `diagnostics` counts them. |
| OSV advisories without any severity | Read as Medium. |
| OSV aliases (a GHSA and a PYSEC for one flaw) | Two findings, one per advisory. |

## Response

`201` for an accepted upload (also when nothing was closed — read `close`), `422` when the file is not a report of
that scanner (nothing is written).

```json
{
  "import_id": 812, "test_id": 3301,
  "product_id": 4, "project_id": 94, "environment_id": 163,
  "scanner": "Trivy Scan",
  "stream": {"label": "Trivy Container Scan / billing-api", "test_title": "Trivy Container Scan",
             "service": "billing-api", "branch_tag": "main"},
  "created": {"project": false, "environment": false, "stream": false,
              "first_stream_in_environment": false, "first_stream_of_scan_type": false},
  "scan_status": "ok",
  "diagnostics": null,
  "run_ordering": "build_id",
  "close": {"requested": true, "performed": true, "closed": 3, "skipped_reason": null},
  "statistics": {"new": 1, "reactivated": 0, "untouched": 40,
                 "before": {"total": 44, "critical": 2, "high": 9, "medium": 30, "low": 3, "info": 0},
                 "after":  {"total": 42, "critical": 2, "high": 8, "medium": 29, "low": 3, "info": 0}},
  "idempotent_replay": false,
  "warnings": [],
  "routing": {"applied": false}
}
```

| Field | Read it as |
|---|---|
| `stream.label` | `title / service / branch`, for display. A stream without a title reads `(untitled)`; like every API value it is English, whatever language the token's user has chosen. |
| `created.stream` | `true` on the first upload of a stream. On any later upload it means a stream field changed. A replay (`idempotent_replay: true`) created nothing: every `created` flag is `false`. |
| `created.first_stream_in_environment` | `true` only when this upload created a stream and the Environment had no other stream (no earlier test or import of any stream) before it. The first stream of a new Environment is expected, not drift: the CI template does not count `created.stream: true` as a problem when this is also `true`. `false` on a replay. |
| `created.first_stream_of_scan_type` | `true` only when this upload created a stream and the Environment had no stream of the same scanner before it. A scanner the CI template has just added makes its first upload a new stream in an existing Environment: that is expected, not drift, and the template does not count `created.stream: true` as a problem when this is `true`. A drifted stream of a scanner the Environment already had (a new `test_title`, `service` or branch) leaves it `false`. Always `true` when `created.first_stream_in_environment` is. `false` on a replay. An older server does not send it. |
| `scan_status` | `ok`: complete report. `incomplete` / `unknown`: stored, but it cannot close anything. |
| `run_ordering` | `build_id` or `arrival`. A stream that never sends `build_id` is ordered by arrival, so a same-day rescan still closes. A stream that mixes both refuses to close on that day. |
| `close.skipped_reason` | Why nothing was closed: `not_requested`, `report_format_invalid`, `report_incomplete: …`, `run_superseded: …` (a newer run already arrived), `run_unknown: …` (order cannot be established). |
| `statistics.before/after` | Open findings of the Project, counted the way the dashboard counts them. |
| `idempotent_replay` | The same commit, build, file and options were uploaded before; the earlier import is returned (same `import_id`) and nothing changed, so `created` is all `false`. A retried CI job lands here. |
| `routing` | `{"applied": false}` unless the Product has DAST routing rules and the scanner is a DAST scanner; then where the findings went (see DAST routing). Every other field describes the uploaded Project's import only. |

### Errors

Error bodies carry `detail` and `scan_status: "rejected"`, and where they help `field`, `suggestions`,
`missing_fields`, `unknown_fields` or `accepted`.

| Status | When |
|---|---|
| `400` | An unknown field (the closest valid field is named), a missing required field, or the report sent as text instead of a file upload (curl needs `-F file=@report.json`, with the `@`); the same for `visited_urls` and `content_index`. |
| `401` | No token, or not a valid one. |
| `403` | The token does not have the `import` scope, or the Project is excluded from scan intake by policy. An installation that requires a licence and has no valid one answers every API call `403` with `{"error": "licence_not_valid", "reason": "<state>", "message": "<sentence>"}`; the CI scripts that installation generates print the reason and the message and fail the job. |
| `409` | The Project belongs to another Product. Move it in the UI, then re-run. |
| `422` | A malformed or over-long value (boolean, severity, `build_id`, `commit_hash`, `scan_scope`, `source_root`, any field above its length limit: `field` names it), an unknown Product or scanner, a report larger than the import limit (`SCAN_IMPORT_MAX_BYTES`, Settings › Scans), or a `content_index` that is over a limit or cannot be read as one (see Content index; nothing is imported). Also a file that is not a report of that scanner: then the body is the import response with `detail`, nothing was imported and nothing was closed. |
| `429` | Too many failed authentications from one address; wait and retry. |
| `500` | Unexpected error. The body carries a `correlation_id` to quote to an admin. |

## Idempotency

Send **both** `commit_hash` and `build_id` and a retried upload is recognised: the same Environment, scanner,
`test_title`, `service`, `branch_tag`, commit, build, file (SHA-256) and options (`minimum_severity`,
`close_old_findings`, `do_not_reactivate`, `scan_scope`) return the earlier import with `idempotent_replay: true`
and nothing changes. With only one of the two, or neither, a retry is imported again as a new run. A `content_index`
file, when sent, is part of this identity too (its SHA-256, as sent): the same file again is a replay, another file a
new import. Without one, the identity is as it always was. `source_root` works the same way: sent, it is part of the
identity (`/builds/app` and `/builds/app/` are one root), and the same upload with another root, or without one, is a
new import.

## DAST routing

A DAST scan runs against one URL, and one URL can front several services. A Product's routing rules (host + path
prefix → Project) send each finding of a DAST upload (`ZAP Scan`, `GitLab DAST Report`, `Nuclei Scan`, `Burp Scan`)
to the Project that owns its URL. Host-only infrastructure scanners (`Tenable Scan`, `OpenVAS Parser`) are not
routed. Without rules nothing changes, and the response says `"routing": {"applied": false}`.

- The longest matching prefix wins. A prefix covers only its own subtree: `/api/billing` takes `/api/billing/7`,
  never `/api/billingx`. The host is compared in lower case with 80/443 dropped; query and fragment are ignored.
- A routed finding is imported into the target Project's Environment of the same name as `environment` (created if
  missing), under this upload's `test_title`, `service` and `branch_tag`. The next upload lands in the same streams.
- A finding no rule takes stays in `project_name`, counted in `routing.unrouted` by reason: `no_matching_rule`,
  `no_url`, or `target_excluded` (the target Project is excluded from scan intake).
- A token scoped to projects or portfolios routes only into Projects it may import into. A finding whose rule names
  another Project stays in `project_name`, counted as `token_scope`. Such a token is not told which Projects are outside
  its scope: they are left out of `targets` (no name, id or rule of theirs) and counted in `outside_token_scope`, in the
  import response, in a replay of an earlier upload and in the preflight alike. The field is there for a scoped token
  only (`0` when every Project the rules send to is in its scope). All-projects tokens and the shared key route to every
  rule's Project, list every target and have no `outside_token_scope`.
- **A clean prefix closes nothing.** A target Project is imported only when the report has findings under its rules;
  otherwise it is listed with `"skipped": "no_findings_under_prefix"` and nothing in it is closed. A report with no
  findings there has not shown that the scanner visited the prefix.
- **A rule added later does not move history.** Findings an earlier upload left in `project_name` close there at the
  next upload with `close_old_findings=true` (this stream no longer contains them) and open as new findings in the
  target Project, without their notes, triage or dates.
- All streams of an upload are written in one transaction: a failure writes none of them. A replay returns the first
  upload's `routing` and writes nothing.
- `skipped` may gain values: treat one you do not know as "skipped". A scoped token never reads `token_scope` there
  (see `outside_token_scope`); an all-projects token can, on a replay of a scoped token's upload.

```json
"routing": {
  "applied": true,
  "targets": [
    {"project": "shop-billing", "project_id": 12, "environment": "prod", "environment_id": 40,
     "import_id": 901, "test_id": 777, "rules": [{"host": "app.example.com", "path_prefix": "/api/billing"}],
     "new": 3, "reactivated": 0, "untouched": 5, "closed": 1, "close_skipped_reason": null,
     "created": {"environment": false, "stream": false}},
    {"project": "shop-users", "project_id": 9, "environment": "prod", "skipped": "no_findings_under_prefix"}
  ],
  "unrouted": {"count": 2, "reasons": {"no_matching_rule": 2}}
}
```

A target's `import_id` is a separate import of that Project; its findings are in the target Project's statistics,
not in this response's `statistics`.

The same upload by a token scoped to the uploaded Project (`project_name`) alone, which has no grant on
`shop-billing` or `shop-users`. It reads a count of them and nothing that identifies them; the findings their rules
would have taken stay in `project_name`, counted under `token_scope`:

```json
"routing": {
  "applied": true,
  "targets": [],
  "outside_token_scope": 2,
  "unrouted": {"count": 5, "reasons": {"no_matching_rule": 2, "token_scope": 3}}
}
```

### Closing with visit evidence

Without evidence, a routed Project's stream is imported only when the report has findings under its rules, and then
it closes whatever the report no longer lists there, like any upload. One finding under a prefix therefore lets the
whole prefix close, even pages the scan never reached. Send evidence of what the scan visited and a routed Project
closes only that:

- A finding closes only when the scan visited its URL and the report no longer lists it. The others stay open and
  are counted in `kept_open.url_not_visited`, a finding with no usable URL included.
- A Project with no findings in this report is still imported, empty, when the scan visited a URL under its rules
  and the Project already has this stream; what the scan found clean there closes. Otherwise it is skipped:
  `prefix_not_visited` (nothing visited under its rules) or `nothing_to_close` (no such stream yet; nothing is
  created).
- URLs are compared by host (lower case, without the default port) and path (without query, fragment or trailing
  `/`). The method does not matter.
- Evidence counts only from a report of a finished run, only with `close_old_findings=true`, and only for routed
  Projects: `project_name` closes as it always has. A replay with a different `visited_urls` file is a new upload.
- More than 100,000 distinct URLs: the list is cut, `visit_evidence.truncated` is `true` and a warning says so. A URL
  past the cut is treated as not visited, so its findings stay open.

Where evidence comes from:

- **GitLab DAST:** the report's own `scan.scanned_resources`. Nothing else to send.
- **ZAP:** its reports list alerts only, so send the URLs its Automation Framework visited as a second file. Add an
  `export` job after the scan jobs:

  ```yaml
    - type: export
      parameters:
        type: url            # one URL a line
        source: history      # every request this ZAP session made
        fileName: /zap/wrk/zap-urls.txt
  ```

  and send it with the report: `-F 'file=@zap.xml' -F 'visited_urls=@zap-urls.txt'`. `source: history` lists every
  request of the ZAP session; run each scan in a fresh ZAP (as a CI job does), or an earlier run's URLs would count as
  visited too.

  The ZAP CI script this service generates runs `zap-baseline.py`, which cannot run an `export` job, so it gives ZAP
  a scan hook (`--hook`) that writes the same list, `zap-urls.txt` beside the report, before ZAP shuts down. The scripts send it only when it is there: with an image or a run that wrote none, the upload goes without
  evidence, as before.
- Burp and Nuclei reports never close findings, with or without evidence.

`routing.visit_evidence` says what the evidence covered (`urls` = `targets` + `origin` + `unmatched`); each imported
target has `visit_evidence.urls` and `kept_open`. A `visited_urls` file that is not used (no routing, a report that
did not finish, or a report with its own list) is named in `warnings`.

## Content index

The advisory content check (Settings › Advisory) tells whether a flagged artifact carries the code an advisory names,
by comparing the artifacts' file lists. A dashboard without internet access has to find those lists locally. The CI
job that built the application has the artifacts at hand (the Maven or Gradle cache, site-packages, `node_modules`)
and can send their lists with the report: `-F 'content_index=@content-index.jsonl.gz'`.

The file is JSON Lines, plain or gzipped, one artifact version a line:

```json
{"ecosystem": "maven", "package": "io.netty:netty-codec-http", "version": "4.1.132.Final", "entries": ["META-INF/MANIFEST.MF", "io/netty/handler/codec/http/HttpObjectDecoder.class"]}
```

| Key | Meaning |
|---|---|
| `ecosystem` | `maven`, `pypi` or `npm`. |
| `package` | Maven `group:artifact`; the PyPI or npm name. PyPI names are compared PEP 503-normalized. |
| `version` | The version the report names, exactly. |
| `sha256` | Optional: the archive's digest, when the job read an archive. |
| `entries` | The archive's file names, as they are: `unzip -Z1` of the jar, the path column of an installed package's `RECORD`, an npm tarball's names (`package/index.js`; a name without `package/` is read as relative to the package's directory). The dashboard keeps what the check compares: `.class` files, Python modules, every npm file. |

- **What to list.** The artifacts of the packages the report names, and only those the job found: leave out one it could
  not find rather than sending it with no entries. Other keys on a line are ignored.
- **Producing it.** The scan-runner image's `runner.py content-index --report <report> --output content-index.jsonl.gz`
  writes this file from the build's caches for the packages a report names (Maven and Gradle caches, an installed
  package's `RECORD`, `node_modules` with its `bundleDependencies`; see `scan-runner/README.md`) and writes no file when
  it found none. The generated CI pipelines (`ci_generator.generate(runner_image=...)`) run it in an optional step and
  add `-F content_index=@content-index.jsonl.gz` to the upload only when the file exists, the way `visited_urls` is
  added. A job that did not build has no caches and sends none; the content check then stays undecided for its
  findings.
- **Limits.** At most 5,000 artifact versions, 200,000 entries each, a line of at most 32 MiB, 512 MiB unpacked, and the
  file within `SCAN_IMPORT_MAX_BYTES`. A file over a limit, or one that is not a content index (a line that is not a
  JSON object, an unknown ecosystem, a Maven package without its group, …), is refused with **422**, naming
  `content_index` and the line; nothing is imported. The preflight refuses it the same way.
- **What it answers for.** The lists are kept with this upload and read only for the findings its report contains. A
  later upload of the stream that reports the same finding without a file leaves them in force; one with a file comes
  first. They never answer for another stream or Project, and they never enter the index the dashboard shares between
  Projects.
- **How long they are kept.** An upload whose file is kept and which may close findings (`close_old_findings=true`, a
  report that shows its run finished, the stream's newest run, and for Trivy a `scan_scope` with `vuln`) replaces the
  lists of the stream's earlier runs, in the same transaction as its import, so a stream keeps about one run's lists;
  any other upload leaves them as they are.
- **What it proves.** The content check reads these lists before any other source. A list that differs from the one
  the dashboard already holds for the same artifact version (from the intel feed, a registry profile or the public
  registry) answers nothing: the finding stays `undecided`, and its evidence names the `conflict`. A list with no code
  is not taken as proof that the artifact holds none; the shared index has to say so too.
- **A file that looks wrong is set aside.** When more than half of its artifacts list no code, the job most likely
  indexed the wrong directory: the file is not kept, a warning says so, and the report is imported as usual. An
  artifact version listed twice with different files is left out and named in `warnings`.

## Preflight

Same fields; `file` is optional (`scan_type=SARIF` is not possible without a file — send the scanner's name). Returns
`200`:

```json
{
  "product_id": 8, "project_id": 99, "environment_id": 145,
  "scanner": "Trivy Scan", "closing_capability": "closes",
  "stream": {"test_title": "Trivy Container Scan", "service": "platform",
             "existing": {"last_import_at": "2026-09-23T06:55:05", "open_findings": 0}},
  "would_create": {"project": false, "environment": false, "stream": false,
                   "first_stream_in_environment": false, "first_stream_of_scan_type": false},
  "warnings": [],
  "routing": {"applied": false}
}
```

`would_create.first_stream_in_environment` is `true` when the stream would be created and the Environment has no other
stream yet: a first upload into a Project and Environment that were just created, not a stream field that drifted.
`would_create.first_stream_of_scan_type` is `true` when the stream would be created and the Environment has no stream of
the same scanner yet (also whenever `first_stream_in_environment` is `true`): a scanner new to the Environment.

When DAST routing applies, `routing` lists every Project the rules send to, with its rules and whether its
Environment would be created. A token scoped to projects reads only the Projects it may import into, and
`outside_token_scope` counts the others, as in the import response. Attach the report as `file` and it also counts
the findings each would get, and those that would stay (`"counted": true`). Attach `visited_urls` too (or a GitLab
DAST report) and it gives each Project's `visit_evidence` and the same `skipped` decision the upload would take.
Nothing is written either way:

```json
"routing": {
  "applied": true, "counted": true,
  "targets": [
    {"project": "shop-billing", "project_id": 12, "environment": "prod", "environment_id": 40,
     "rules": [{"host": "app.example.com", "path_prefix": "/api/billing"}],
     "would_create": {"environment": false}, "findings": 3},
    {"project": "shop-users", "project_id": 9, "environment": "prod", "environment_id": null,
     "rules": [{"host": "app.example.com", "path_prefix": "/api/users"}],
     "would_create": {"environment": true}, "findings": 0, "skipped": "no_findings_under_prefix"}
  ],
  "unrouted": {"count": 2, "reasons": {"no_matching_rule": 2}}
}
```

## Upload from any shell

Send every text field with `curl --form-string`, and only the report with `-F`. `-F` reads a value that starts with
`@` or `<` as a file to attach, and treats `;type=` inside a value as an option, so a name containing any of these
would silently change the request. `--form-string` sends the value as it is.

```sh
printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
  --form-string 'product_name=northwind' \
  --form-string 'project_name=northwind-billing-api' \
  --form-string 'environment=Tag Release' \
  --form-string 'scan_type=Trivy Scan' \
  --form-string 'test_title=Trivy Container Scan' \
  --form-string 'service=billing-api' \
  --form-string 'close_old_findings=true' \
  --form-string 'scan_scope=vuln,secret' \
  --form-string "build_id=$BUILD_ID" \
  --form-string "commit_hash=$COMMIT_SHA" \
  -F 'file=@trivy.json' \
  "$SECOPS_URL/api/v3/import-scan/"
```

`-H @-` reads the header from standard input, so the token is not on curl's command line (where other users of the
machine could see it in the process list). `--fail-with-body` makes curl exit non-zero on a refused upload and still
print the reason.

Send `repository_url` the same way, as the repository's web address. Take any credentials out first
(`user:password@`): the server stores an address as it receives it. The CI generator's scripts do this, and send
nothing that is not an http(s) address.

Before the first upload of a stream with `close_old_findings=true`, run the same fields against the preflight: if
`would_create.stream` is `true` and you did not mean to start a new stream, a field differs from the existing one.

## GitLab CI example

Two jobs: the scan job runs the scanner in its own image and keeps the report as an artifact; the upload job runs in
a small curl image (POSIX `sh`, no bash, no jq), sends the preflight and then the report. A scanner that fails (an exit
code that is neither "clean" nor "found something") fails the scan job, and nothing is uploaded. The token is a
masked, protected CI/CD variable `SECOPS_API_TOKEN` and appears only in the upload job. Both jobs run on the default
branch only: branches do not separate streams, so a scan of a merge request or a feature branch would close the
default branch's findings. The CI generator writes these jobs for every scanner; this is its output for Trivy.

```yaml
# Report: JSON (trivy --format json).
# Note: scan_scope is the --scanners list of this run; only those classes are closed.
# Note: For a container image, run trivy image with the same options instead of trivy fs.
#
# Add these jobs to .gitlab-ci.yml. CI/CD variables (Settings > CI/CD > Variables):
#   SECOPS_API_TOKEN    masked and protected: an API token with the import scope (Integrations > API tokens)
#   SECOPS_URL          optional: the dashboard address, default https://secops.example.com
#   SECOPS_NEW_STREAM   true allows the first upload of a new stream (skips the check)
# The build number, commit, branch and repository address come from GitLab ($CI_PIPELINE_ID, $CI_COMMIT_SHA,
# $CI_COMMIT_REF_NAME, $CI_PROJECT_URL).
# The jobs use the `test` stage. If your .gitlab-ci.yml lists its own `stages:` without `test`, add it or
# change the `stage:` lines: GitLab refuses a job whose stage is not listed.
# A second scanner in the same file: add only its jobs. Job names carry the scanner's name, so two
# scanners do not collide, and the CI/CD variables above are shared.

secops-trivy-scan-scan:
  stage: test
  image:
    name: 'aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969'
    entrypoint: [""]
  rules:
    # Your default branch only: a scan of another branch would close the default branch's findings.
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    - |
      set -eu
      REPORT='trivy.json'
      SCAN_SCOPE='vuln,secret'
      SCAN_TARGET='.'
      # Run the scanner. Exit 0: a clean run. Any other exit code is a failure, and a failed
      # run is not uploaded: a partial report must not close findings.
      set +e
      trivy fs --scanners "${SCAN_SCOPE}" --list-all-pkgs --format json --output "${REPORT}" "${SCAN_TARGET}"
      rc=$?
      set -e
      case "$rc" in
        0) ;;
        *) echo 'Trivy Scan failed'" (exit $rc); nothing was uploaded." >&2; exit "$rc" ;;
      esac
      if [ ! -f "$REPORT" ]; then
        echo "Report $REPORT not found; nothing was uploaded." >&2
        exit 1
      fi
  artifacts:
    when: always
    expire_in: 1 day
    paths:
      - 'trivy.json'

secops-trivy-scan-upload:
  stage: test
  image:
    name: 'curlimages/curl:8.22.0@sha256:58adaa4e8dca9c988bae2aba4ab3434a0bb2da16bbe3f92dec39ec7785166777'
    entrypoint: [""]
  rules:
    # Your default branch only: a scan of another branch would close the default branch's findings.
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  needs:
    - job: secops-trivy-scan-scan
      artifacts: true
  variables:
    SECOPS_BUILD_ID: $CI_PIPELINE_ID
    SECOPS_COMMIT: $CI_COMMIT_SHA
    SECOPS_BRANCH: $CI_COMMIT_REF_NAME
    SECOPS_REPOSITORY_URL: $CI_PROJECT_URL
  script:
    - |
      set -eu
      REPORT='trivy.json'
      SCAN_SCOPE='vuln,secret'
      SCAN_TARGET='.'
      : "${SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to an API token with the import scope (Integrations > API tokens).}"
      DEFAULT_SECOPS_URL='https://secops.example.com'
      SECOPS_URL="${SECOPS_URL:-$DEFAULT_SECOPS_URL}"
      secops_curl() {
        # The token goes to curl on stdin, not on its command line.
        printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- "$@"
      }
      if [ ! -f "$REPORT" ]; then
        echo "Report $REPORT not found; nothing was uploaded." >&2
        exit 1
      fi
      set -- \
        --form-string 'product_name=northwind' \
        --form-string 'project_name=northwind-billing-api' \
        --form-string 'environment=Tag Release' \
        --form-string 'scan_type=Trivy Scan' \
        --form-string 'test_title=Trivy Container Scan' \
        --form-string 'service=billing-api' \
        --form-string 'close_old_findings=true' \
        --form-string "scan_scope=${SCAN_SCOPE}" \
        --form-string 'scanner_version=0.74.0'
      if [ -n "${SECOPS_BRANCH:-}" ]; then set -- "$@" --form-string "branch_tag=${SECOPS_BRANCH}"; fi
      if [ -n "${SECOPS_BUILD_ID:-}" ]; then set -- "$@" --form-string "build_id=${SECOPS_BUILD_ID}"; fi
      if [ -n "${SECOPS_COMMIT:-}" ]; then set -- "$@" --form-string "commit_hash=${SECOPS_COMMIT}"; fi
      # The repository address, without credentials: only an http(s) address is sent.
      if [ -n "${SECOPS_REPOSITORY_URL:-}" ]; then
        secops_repository=$(printf '%s' "$SECOPS_REPOSITORY_URL" | tr -d '\r\n' | sed -e 's|^\([A-Za-z][A-Za-z0-9+.-]*://\)[^/]*@|\1|' -e '/@/d' -e 's/[?#].*$//' -e '\|^https\{0,1\}://[^/]|!d')
        if [ -n "$secops_repository" ]; then
          set -- "$@" --form-string "repository_url=${secops_repository}"
        else
          echo "SECOPS_REPOSITORY_URL is not a plain http(s) address; repository_url is not sent." >&2
        fi
      fi
      # close_old_findings=true: a changed test_title, service, scan_type or environment would start a
      # new stream, and the old stream's findings would never be closed. The preflight says so first.
      if [ "${SECOPS_NEW_STREAM:-}" != "true" ]; then
        if ! preflight=$(secops_curl "$@" "${SECOPS_URL%/}/api/v3/import-scan/preflight/"); then
          printf '%s\n' "$preflight" >&2
          echo "The preflight refused these fields; nothing was uploaded." >&2
          exit 1
        fi
        would_create=$(printf '%s' "$preflight" | tr -d ' \t\r\n' | sed -n 's/.*"would_create":{\([^}]*\)}.*/\1/p')
        case ",$would_create," in
          *',"stream":false,'*) ;;
          *',"stream":true,'*)
            echo "This upload would start a new stream. Check test_title, service, scan_type and environment," >&2
            echo "or set SECOPS_NEW_STREAM=true for a genuinely new scan." >&2
            exit 1 ;;
          *)
            echo "The preflight answer could not be read, so the new-stream check cannot pass." >&2
            echo "Set SECOPS_NEW_STREAM=true to upload without it." >&2
            exit 1 ;;
        esac
      fi
      if ! response=$(secops_curl "$@" -F "file=@${REPORT}" "${SECOPS_URL%/}/api/v3/import-scan/"); then
        printf '%s\n' "$response" >&2
        echo "The upload was refused; see the message above." >&2
        exit 1
      fi
      if command -v jq >/dev/null 2>&1; then
        printf '%s\n' "$response" | jq '{scanner, created, close, idempotent_replay, warnings}'
      else
        printf '%s\n' "$response"
      fi
```

## GitHub Actions example

One job on `ubuntu-latest`: the scanner runs with `docker run` in its pinned image, as the runner's user, with its
cache outside the checkout (`$RUNNER_TEMP`); the upload runs in the runner's shell. The token is the repository
secret `SECOPS_API_TOKEN`; `SECOPS_URL` and `SECOPS_NEW_STREAM` are optional repository variables. The workflow runs
on pushes to the default branch and by hand, never on pull requests, for the same reason as above. This is the
generator's output for Trivy. The generator writes Azure DevOps pipelines and Jenkins declarative pipelines the same
way: the scanner through `docker run` on the agent, the upload from the agent's shell, the default branch only. Its
Bitbucket Pipelines file is shaped like GitLab's: the scanner in its own image in one step, the upload in the curl
image in a second step, the report as a step artifact; it does not use the Docker service, because Bitbucket Cloud lets
`docker run -v` mount only paths under the clone directory.

```yaml
# Report: JSON (trivy --format json).
# Note: scan_scope is the --scanners list of this run; only those classes are closed.
# Note: For a container image, run trivy image with the same options instead of trivy fs.
#
# Save as .github/workflows/secops-trivy-scan.yml. Repository settings > Secrets and variables > Actions:
#   secret SECOPS_API_TOKEN      an API token with the import scope (Integrations > API tokens)
#   variable SECOPS_URL          optional: the dashboard address, default https://secops.example.com
#   variable SECOPS_NEW_STREAM   true allows the first upload of a new stream (skips the check)
# The build number, commit, branch and repository address come from GitHub (GITHUB_RUN_ID, GITHUB_SHA,
# GITHUB_REF_NAME, GITHUB_SERVER_URL, GITHUB_REPOSITORY).
name: 'SecOps: Trivy Scan'
on:
  push:
    branches:
      # Your default branch only: branches do not separate streams, so a scan of another branch
      # would close the default branch's findings.
      - main
  workflow_dispatch: {}
permissions:
  contents: read
jobs:
  secops-trivy-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          persist-credentials: false
      - name: Scan
        shell: sh
        run: |
          set -eu
          REPORT='trivy.json'
          SCAN_SCOPE='vuln,secret'
          SCAN_TARGET='.'
          SECOPS_CACHE="${SECOPS_CACHE:-$RUNNER_TEMP/secops-cache}"
          mkdir -p "${SECOPS_CACHE}/tmp"
          # Run the scanner. Exit 0: a clean run. Any other exit code is a failure, and a failed
          # run is not uploaded: a partial report must not close findings.
          set +e
          docker run --rm --user "$(id -u):$(id -g)" -e HOME=/secops-cache -e TMPDIR=/secops-cache/tmp -v "$PWD:/src" -w /src -v "${SECOPS_CACHE}:/secops-cache" --entrypoint trivy 'aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969' fs --scanners "${SCAN_SCOPE}" --list-all-pkgs --format json --output "${REPORT}" "${SCAN_TARGET}"
          rc=$?
          set -e
          case "$rc" in
            0) ;;
            *) echo 'Trivy Scan failed'" (exit $rc); nothing was uploaded." >&2; exit "$rc" ;;
          esac
          if [ ! -f "$REPORT" ]; then
            echo "Report $REPORT not found; nothing was uploaded." >&2
            exit 1
          fi
      - name: Upload
        shell: sh
        env:
          SECOPS_API_TOKEN: ${{ secrets.SECOPS_API_TOKEN }}
          SECOPS_URL: ${{ vars.SECOPS_URL }}
          SECOPS_NEW_STREAM: ${{ vars.SECOPS_NEW_STREAM }}
        run: |
          set -eu
          : "${SECOPS_BUILD_ID:=$GITHUB_RUN_ID}"
          : "${SECOPS_COMMIT:=$GITHUB_SHA}"
          : "${SECOPS_BRANCH:=$GITHUB_REF_NAME}"
          if [ -n "${GITHUB_SERVER_URL:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then : "${SECOPS_REPOSITORY_URL:=${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}}"; fi
          REPORT='trivy.json'
          SCAN_SCOPE='vuln,secret'
          SCAN_TARGET='.'
          : "${SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to an API token with the import scope (Integrations > API tokens).}"
          DEFAULT_SECOPS_URL='https://secops.example.com'
          SECOPS_URL="${SECOPS_URL:-$DEFAULT_SECOPS_URL}"
          secops_curl() {
            # The token goes to curl on stdin, not on its command line.
            printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- "$@"
          }
          if [ ! -f "$REPORT" ]; then
            echo "Report $REPORT not found; nothing was uploaded." >&2
            exit 1
          fi
          set -- \
            --form-string 'product_name=northwind' \
            --form-string 'project_name=northwind-billing-api' \
            --form-string 'environment=Tag Release' \
            --form-string 'scan_type=Trivy Scan' \
            --form-string 'test_title=Trivy Container Scan' \
            --form-string 'service=billing-api' \
            --form-string 'close_old_findings=true' \
            --form-string "scan_scope=${SCAN_SCOPE}" \
            --form-string 'scanner_version=0.74.0'
          if [ -n "${SECOPS_BRANCH:-}" ]; then set -- "$@" --form-string "branch_tag=${SECOPS_BRANCH}"; fi
          if [ -n "${SECOPS_BUILD_ID:-}" ]; then set -- "$@" --form-string "build_id=${SECOPS_BUILD_ID}"; fi
          if [ -n "${SECOPS_COMMIT:-}" ]; then set -- "$@" --form-string "commit_hash=${SECOPS_COMMIT}"; fi
          # The repository address, without credentials: only an http(s) address is sent.
          if [ -n "${SECOPS_REPOSITORY_URL:-}" ]; then
            secops_repository=$(printf '%s' "$SECOPS_REPOSITORY_URL" | tr -d '\r\n' | sed -e 's|^\([A-Za-z][A-Za-z0-9+.-]*://\)[^/]*@|\1|' -e '/@/d' -e 's/[?#].*$//' -e '\|^https\{0,1\}://[^/]|!d')
            if [ -n "$secops_repository" ]; then
              set -- "$@" --form-string "repository_url=${secops_repository}"
            else
              echo "SECOPS_REPOSITORY_URL is not a plain http(s) address; repository_url is not sent." >&2
            fi
          fi
          # close_old_findings=true: a changed test_title, service, scan_type or environment would start a
          # new stream, and the old stream's findings would never be closed. The preflight says so first.
          if [ "${SECOPS_NEW_STREAM:-}" != "true" ]; then
            if ! preflight=$(secops_curl "$@" "${SECOPS_URL%/}/api/v3/import-scan/preflight/"); then
              printf '%s\n' "$preflight" >&2
              echo "The preflight refused these fields; nothing was uploaded." >&2
              exit 1
            fi
            would_create=$(printf '%s' "$preflight" | tr -d ' \t\r\n' | sed -n 's/.*"would_create":{\([^}]*\)}.*/\1/p')
            case ",$would_create," in
              *',"stream":false,'*) ;;
              *',"stream":true,'*)
                echo "This upload would start a new stream. Check test_title, service, scan_type and environment," >&2
                echo "or set SECOPS_NEW_STREAM=true for a genuinely new scan." >&2
                exit 1 ;;
              *)
                echo "The preflight answer could not be read, so the new-stream check cannot pass." >&2
                echo "Set SECOPS_NEW_STREAM=true to upload without it." >&2
                exit 1 ;;
            esac
          fi
          if ! response=$(secops_curl "$@" -F "file=@${REPORT}" "${SECOPS_URL%/}/api/v3/import-scan/"); then
            printf '%s\n' "$response" >&2
            echo "The upload was refused; see the message above." >&2
            exit 1
          fi
          if command -v jq >/dev/null 2>&1; then
            printf '%s\n' "$response" | jq '{scanner, created, close, idempotent_replay, warnings}'
          else
            printf '%s\n' "$response"
          fi
```

## DAST routing sources

`POST /api/v3/dast-route-sources/` sends a cluster's routing manifests (Kubernetes Ingress and Gateway API HTTPRoute
objects) or an OpenAPI document to a Product's DAST routing suggestions, from CI. It is the CI form of loading a file
on the Product's DAST routing page, Suggestions tab: the same reader, the same limits, and the same rule that the
latest file of a name is the current one. It writes no routing rule. The suggestions it feeds are on that page, for
the people who may write rules; the answer carries counts only.

The token needs the `import` scope and must cover the Product: all projects, the Product itself, or at least one of
its Projects. Otherwise the answer is `403 {"detail": "Token is not scoped to this product."}`, whether the Product
exists or not.

| Field | Meaning |
|---|---|
| `product_name` | Required. The Product (portfolio), e.g. `northwind`. It must exist. |
| `kind` | Optional: `ingress`, `httproute`, `k8s` or `openapi`; without it the file says what it is. A file that does not hold the kind sent is a 422. `k8s` takes any Kubernetes routing list and keeps one source whether or not the list holds HTTPRoutes, so the CI recipe sends `kind=k8s`. |
| `file` | Required, as a file upload: `kubectl get ingress,httproute -A -o json` output (JSON or YAML, also several documents), or an OpenAPI 3.x or Swagger 2.0 document, at most 2 MiB. Its name is the source's name: a later file of the same name and kind replaces it, so give each cluster its own. |

Only names, namespaces, hosts, paths and backends are read. A Secret, a ConfigMap or any other kind in the file is
skipped unread, and so are annotations and TLS secret names. The file itself is not kept.

```json
{"stored": true, "kind": "k8s", "entries": 14, "warnings": 1, "superseded": 1}
```

| Status | When |
|---|---|
| `201` | Stored. `entries`: the routing rows read; `warnings`: what was skipped and why (a wildcard host, a rule without a host; the kinds skipped unread count as one); `superseded`: the earlier sources of the same name and kind it replaces. |
| `200` | The same content is already current: nothing was written and `stored` is `false`. A retried job lands here. |
| `400` | A missing or unknown field, the file sent as text instead of a file upload (`-F file=@k8s-routes.json`, with the `@`), or a file the reader refuses: not YAML or JSON, a custom YAML tag, a YAML alias (`*name`), more than 500 documents, 2,000 rows or 5,000 OpenAPI paths, an OpenAPI path longer than 2,048 characters, no Ingress, HTTPRoute or OpenAPI document, or manifests and OpenAPI in one file. `detail` says which. |
| `401` | No token, or not a valid one. |
| `403` | The token does not have the `import` scope, or does not cover the Product (also when it does not exist). |
| `413` | The file, or the whole request (also one sent chunked, without a length), is larger than 2 MiB. |
| `422` | An unknown Product (for a token that covers all projects; `suggestions` names close ones), or a `kind` that is not one of the four or that the file does not hold. |
| `429` | Too many failed authentications from one address, or too many uploads; wait and retry. |
| `500` | Unexpected error. The body carries a `correlation_id` to quote to an admin. |

### Routing manifests from GitLab CI

The CI generator writes the recipe "Kubernetes routing manifests" for a shell, a curl command, GitLab CI and GitHub
Actions. In GitLab it is two jobs. The first runs `kubectl get ingress,httproute -A -o json` in a kubectl image and
keeps the file as an artifact; on a cluster without the Gateway API there is no HTTPRoute, and it lists the Ingresses
only. The second sends the file from the curl image, and only it uses the token. Access to the cluster is yours to
give: a file-type CI/CD variable `KUBECONFIG`, or the GitLab agent's context in `SECOPS_K8S_CONTEXT`. `-A` needs the
right to list Ingresses and HTTPRoutes in every namespace; `SECOPS_K8S_NAMESPACE` reads one namespace instead. This is
the generator's output:

```yaml
# Sends the cluster's Ingress and HTTPRoute objects (kubectl get ingress,httproute -A -o json) to the DAST routing
# suggestions of the Product named in product_name below. It writes no routing rule: the suggestions
# are on the Product's DAST routing page, Suggestions tab, for the people who may write rules.
# Note: Reads Ingress and HTTPRoute objects only (names, hosts, paths, backends); no Secret is asked for.
# Note: -A needs the right to list them in every namespace; SECOPS_K8S_NAMESPACE reads one namespace instead.
# Note: The file name is the source's name: a later file of the same name replaces it; one name per cluster.
#
# Add these jobs to .gitlab-ci.yml, after the job that deploys. CI/CD variables (Settings > CI/CD >
# Variables):
#   SECOPS_API_TOKEN      masked and protected: an API token with the import scope (Integrations > API tokens)
#   SECOPS_URL            optional: the dashboard address, default https://secops.example.com
#   KUBECONFIG            a file variable with access to the cluster, unless the GitLab agent gives it
#   SECOPS_K8S_CONTEXT    optional: the kubectl context, e.g. the agent's <project path>:<agent name>
#   SECOPS_K8S_NAMESPACE  optional: read this namespace only; default: every namespace (-A)

secops-k8s-routes-read:
  stage: deploy
  image:
    name: 'alpine/k8s:1.34.1@sha256:ec714df3813b5405292860f8a1c55c5727bf8c33c88992f1e981efad8065547f'
    entrypoint: [""]
  rules:
    # The default branch only; give both jobs the rule of the job that deploys.
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  # Run it after the deploy: add `needs: [<the deploy job>]`, or put it in a later stage.
  script:
    - |
      set -eu
      ROUTES='k8s-routes.json'
      # Which namespaces: every one (-A), or SECOPS_K8S_NAMESPACE only. SECOPS_K8S_CONTEXT picks the kubectl
      # context (the GitLab agent's, for example); without it the current one is used.
      if [ -n "${SECOPS_K8S_NAMESPACE:-}" ]; then set -- -n "$SECOPS_K8S_NAMESPACE"; else set -- -A; fi
      if [ -n "${SECOPS_K8S_CONTEXT:-}" ]; then kubectl config use-context "$SECOPS_K8S_CONTEXT"; fi
      if ! kubectl get ingress,httproute "$@" -o json > "$ROUTES"; then
        # A cluster without the Gateway API has no HTTPRoute, and kubectl refuses the pair; anything else fails
        # again below and stops the job, so nothing is sent.
        echo "kubectl could not list HTTPRoutes; listing Ingresses only." >&2
        kubectl get ingress "$@" -o json > "$ROUTES"
      fi
  artifacts:
    expire_in: 1 day
    paths:
      - 'k8s-routes.json'

secops-k8s-routes-upload:
  stage: deploy
  image:
    name: 'curlimages/curl:8.22.0@sha256:58adaa4e8dca9c988bae2aba4ab3434a0bb2da16bbe3f92dec39ec7785166777'
    entrypoint: [""]
  rules:
    # The default branch only; give both jobs the rule of the job that deploys.
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  needs:
    - job: secops-k8s-routes-read
      artifacts: true
  script:
    - |
      set -eu
      ROUTES='k8s-routes.json'
      : "${SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to an API token with the import scope (Integrations > API tokens).}"
      DEFAULT_SECOPS_URL='https://secops.example.com'
      SECOPS_URL="${SECOPS_URL:-$DEFAULT_SECOPS_URL}"
      secops_curl() {
        # The token goes to curl on stdin, not on its command line.
        printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- "$@"
      }
      if [ ! -f "$ROUTES" ]; then
        echo "$ROUTES not found; nothing was sent." >&2
        exit 1
      fi
      # The file name is the source's name: a later file of the same name replaces it.
      if ! response=$(secops_curl --form-string 'product_name=northwind' --form-string 'kind=k8s' \
          -F "file=@${ROUTES}" "${SECOPS_URL%/}/api/v3/dast-route-sources/"); then
        printf '%s\n' "$response" >&2
        echo "The routing manifests were refused; see the message above." >&2
        exit 1
      fi
      printf '%s\n' "$response"
```

## Platform scans

Instead of uploading a report, a token can ask the platform to scan an Environment's repository: it clones the
repository at a branch or tag in an isolated runner, scans it and imports the result. Use it when no pipeline of your
own scans that code. Five calls:

| Call | Token scope | Purpose |
|---|---|---|
| `POST /api/v3/scans/` | `scan` | Queue a scan. |
| `GET /api/v3/scans/readiness/` | `scan` | Whether a scan can start (`?environment_id=` checks that Environment too). Writes nothing. |
| `GET /api/v3/scans/definitions/` | `scan` | The saved scan definitions the token may start with `definition` (see [Scan definitions](#scan-definitions)). |
| `GET /api/v3/scans/<job_id>/` | `read` | The job, its scanners and their reports. |
| `GET /api/v3/scans/<job_id>/logs/` | `scan_logs` | The runner's output. `?container=` and `?attempt=` select one. |

**Token.** `scan_logs` is never implied by `read` or `scan`. A scan needs a token that acts on specific Projects or
Products (chosen when an admin creates it under **Integrations › API tokens**); a token for all projects and the
shared API key can read a job but cannot start a scan or read logs: `403` with the reason.

**Not a CI upload, but the same lifecycle.** A platform scan writes its own stream, `Manual Scan (<scanner>)` with the
service `manual-scan`, and re-imports into it as a CI upload does (RUNSCAN-01): a successful scan of the whole
repository closes the findings of that stream it no longer reports and reopens a closed one it reports again. A scan of
some paths, a failed, cancelled or timed-out scan, and one that left dependencies unchecked close nothing; neither does
the report of an older job that arrives after a newer one. Trivy declares `vuln` as its scope, so it never closes a
licence, secret or misconfiguration finding. It does not continue the stream your CI uploads to and never closes a
finding of it. Starting a scan this way on every deploy keeps its stream current.

Start a scan (`environment_id` is the Environment's id, as returned in an import response):

```sh
# The token goes to curl on stdin, not on its command line.
printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
  -H 'Content-Type: application/json' \
  --data '{"environment_id": 42, "ref": "main", "scanner": "Trivy"}' \
  "${SECOPS_URL%/}/api/v3/scans/"
```

| Field | Required | Meaning |
|---|---|---|
| `environment_id` | yes | The Environment to scan, an integer. It needs a repository address on a host that has an enabled connection. |
| `ref` | yes | The branch or tag. It is resolved to a commit when the job is queued. Not for a DAST (ZAP) `definition`: leave it out or send an empty string; a `ref` with a value is **400** (see [DAST scan definitions](#dast-scan-definitions)). |
| `scope` | no | Repository paths to scan, separated by commas or new lines. The repository root when empty. |
| `scanner` | no | One scanner, e.g. `Trivy` or `Semgrep`. The installation's default scanners when empty. |
| `semgrep_rulesets` | no | An array of Semgrep rule packs to combine. Only with `Semgrep`. A Semgrep Registry pack (`p/default`, a URL) is refused with `409` unless an administrator turned on Semgrep Registry rules; the default is the open rules bundled in the runner image. |
| `image_ref` | no | A digest-pinned image (`<image>@sha256:...`), for `Trivy Image` only. |
| `image_registry_id` | no | `Trivy Image` only: the private registry login, as the id of a Container image registry (OCI) profile under Settings > Package Registries, or `"none"` for no login. The profile must be enabled, on the image's host and open to the Environment's Project; otherwise **409**. An empty or null value is **400**. Without the field the image's host decides: its one login this Project may use, none when there is none, and **409** naming this field when the Project may use several. A definition that keeps a login is its source: another value beside it is **409**. |
| `definition` | no | A saved scan definition of the Environment's Project, by name (or id): the scanner, scope and options it holds run instead of the request's own. Not with `scanner`, `scope` or `semgrep_rulesets` (**400**). See [Scan definitions](#scan-definitions). |

`201` returns the job: `id`, `status`, `stage`, `commit_sha`, `scanners`, `trigger_source` (`API`) and the rest of the
fields the OpenAPI document lists; a scan started from a definition also carries `definition`
(`{"id": 7, "name": "semgrep-go", "version": 3, "source": "project"}`); `target` is null except on a DAST scan, where it is the host and nothing else, and `ref` and `commit_sha` are null there. Poll `GET /api/v3/scans/<id>/`; the job is finished when `is_terminal` is `true`.
`status` `succeeded` means every scanner delivered a report; `partial_success` means some did not (`missing_scanners`
names them); a `201` only means the request was recorded. The reports become imports (`import_ids`) in the Environment.

**`error` on a task is not always a failure.** A task whose `status` is `succeeded` can still carry a non-null `error`:
it is a note about an incomplete result, not a failure (today: Trivy could not determine the version of some Maven
dependencies, so it did not check them and their child dependencies). The report is delivered and its findings are real.
Clients decide success from `status`, never from whether `error` is set. The task entry of `GET /scans/<id>/status.json`
(the page's JSON, session-authenticated, not this API) also carries `maven_missing_parents`: `null`, or `{"coordinates":
[...], "total": n}`, the parent POMs and BOMs of that incomplete Maven scan which the scan's Maven repository did not hold
(at most 20 `groupId:artifactId:version`; `total` counts all of them). It is a hint for a person, not a result.

**Gates**, in the order they apply:

1. The token is valid, has the scope and acts on at least one Project or Product (`401`, `403`); a start over the
   limit below is refused here too (`429`).
2. The body is a JSON object with the right types, an integer `environment_id` and a `ref` (a DAST definition takes
   none); a `definition` is a non-empty name or id and does not come with `scanner`, `scope` or `semgrep_rulesets`
   (`400`).
3. The Environment exists and is inside the token's Projects. One that does not exist and one outside the token read
   the same, `404 {"detail": "Environment <id> not found."}`, so a token learns nothing about a Project it has no row
   for. The same holds for a job id. A `definition` is looked up inside that Environment's Project only: one that does
   not exist, one that was deleted and one of another Project all read `404 {"detail": "Scan definition not found."}`.
4. Scans are switched on for the installation (`403`; the readiness call names the blocked check).
5. `ref` is a valid name and `scope` holds allowed paths, and the Environment's repository address resolves to a host
   with an enabled connection (`422`); the host resolves `ref` to a commit (`502` when it cannot answer).
6. The Environment has no active scan (`409`). One scan runs per Environment at a time; wait for `is_terminal`.

A token may start 10 scans a minute. Over that, the answer is `429` with `Retry-After`; nothing is queued.

| Status | When |
|---|---|
| `201` | Queued (start). |
| `200` | The job, the readiness checks or the logs. |
| `400` | The body is not a JSON object, a field has the wrong type, or `environment_id` or `ref` is missing (`environment_id` also when it is not an integer); `definition` is empty, or comes with `scanner`, `scope` or `semgrep_rulesets`; a DAST definition comes with a `ref` that has a value, or with `image_ref` or `image_registry_id`; a `limit`, `offset` or `environment_id` of the definitions list is not a whole number. |
| `401` | No token, or not a valid one. |
| `403` | The token lacks the scope, has no Project or Product row to scan with, or scans are switched off; or a DAST scan is started with a token made by someone who is not a maintainer or owner of the Project. |
| `404` | No such Environment or job, or one outside the token's Projects (the same answer); no such scan definition in the Environment's Project. |
| `409` | The Environment already has an active scan; the options do not fit together (Semgrep rulesets with another scanner, a Semgrep Registry pack while Semgrep Registry rules are off, a mutable image tag); another DAST scan of the same host is running; or `container` is not one of this scan's. |
| `422` | The Environment has no usable repository address, `ref` is not a valid branch or tag name, a path in `scope` is not allowed, or the scan definition is turned off, runs only on another Environment of the Project or has a scanner with no runner adapter; for a DAST definition, its host is not on the Product's DAST host list or ZAP is not set up on this installation. |
| `429` | More than 10 starts a minute for this token; or too many failed authentications from this address. |
| `500` | Unexpected error. The body carries a `correlation_id` to quote to an admin. |
| `502` | The repository host could not resolve `ref`. |

Every error body is `{"detail": "..."}`.

### Scan definitions

A Project keeps named, saved scan configurations: one scanner, its options and
scope, optionally bound to one Environment. A pipeline that holds only the definition's name starts the scan with
`definition`; the platform reads the definition's current version when the scan is queued and freezes it into the job,
so the options never travel through CI and a later edit does not change a scan that is already queued.

```sh
# The token goes to curl on stdin, not on its command line.
printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
  -H 'Content-Type: application/json' \
  --data '{"environment_id": 42, "ref": "main", "definition": "semgrep-go"}' \
  "${SECOPS_URL%/}/api/v3/scans/"
```

```json
{"id": 118, "status": "queued", "scanners": ["Semgrep"], "trigger_source": "API", "...": "...",
 "definition": {"id": 7, "name": "semgrep-go", "version": 3, "source": "project"}}
```

- `definition` is the definition's name (matched without regard to case) or its id. The definition is the one source of
  the scanner, scope and Semgrep rulesets, so `scanner`, `scope` or `semgrep_rulesets` in the same body is **400** with
  `{"detail": "definition is the one source of the scanner, scope and Semgrep rulesets; do not send scanner, scope or
  semgrep_rulesets with it."}`. `image_ref` stays allowed: a `Trivy Image` definition scans the image you name.
- The definition must belong to the Environment's Project, so a token learns nothing about another Project's
  definitions (**404**). A definition that is turned off, or bound to another Environment of the Project, is **422**
  with the reason.
- A name resolves in this order: the Project's own definition of that name, turned on or off, else its Product's
  template of that name, else **404**. A Product's template is written once on the Product and inherited by every
  Project of it; a Project overrides it by saving its own definition of the same name, and turns it off for itself with a
  turned-off definition of that name (**422**, as above). The `definition` object of the **201** says which one ran:
  `source` is `project` or `product` (a template). A scan freezes the version it starts with, so a template edit
  changes a Project's next scan and no queued or running one.
- The scan is recorded with the token as its actor, and its audit row ends with `definition=<name> v<version>`.

`GET /api/v3/scans/definitions/` lists what the token may start: for each Project it acts on, the live, turned-on
definitions whose scanner this installation can run: the Project's own (`source` `project`) and the templates it inherits
from its Product (`source` `product`). A template the Project overrides, or turned off, is not listed for it, so the list
is what `definition` can name in that Project. A template that several Projects inherit appears once per Project
(same `id`, a different `project_id`). `?environment_id=` narrows the list to the definitions that Environment may
run (its Project, bound to it or to no Environment); an Environment outside the token is **404**.

```sh
printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
  "${SECOPS_URL%/}/api/v3/scans/definitions/?environment_id=42&limit=100"
```

```json
{"count": 3, "total": 3, "limit": 100, "offset": 0, "next": null, "previous": null,
 "results": [
  {"id": 7, "name": "semgrep-go", "scanner": "Semgrep", "project_id": 12, "project": "northwind-api",
   "environment_id": null, "environment": null, "version": 3, "source": "project"},
  {"id": 9, "name": "trivy-strict", "scanner": "Trivy", "project_id": 12, "project": "northwind-api",
   "environment_id": 42, "environment": "Tag Release", "version": 1, "source": "project"},
  {"id": 21, "name": "gitleaks-default", "scanner": "Gitleaks", "project_id": 12, "project": "northwind-api",
   "environment_id": null, "environment": null, "version": 2, "source": "product"}]}
```

A row names the definition, its scanner, Project, Environment (`null`: any Environment of the Project; always `null`
for a template), current version and `source`. It does not list the options, extra arguments or scope: a pipeline needs only the name, and the definition's
page shows the rest. The list is paged with `limit` (1 to 1000, default 1000) and `offset`, in id order (then Project id); follow the
`Link` header's `rel="next"` (also the body's `next`). `X-Total-Count` holds the total.

### DAST scan definitions

A definition whose scanner is `ZAP` scans a saved web address from the platform's own scan runner: the pipeline sends
the definition's name and nothing else, so it holds no URL and no login. It is listed by `GET /api/v3/scans/definitions/`
(`"scanner": "ZAP"`) and started like any other:

```sh
printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
  -H 'Content-Type: application/json' \
  --data '{"environment_id": 42, "definition": "dast-dev"}' \
  "${SECOPS_URL%/}/api/v3/scans/"
```

```json
{"id": 131, "status": "queued", "scanners": ["ZAP"], "trigger_source": "API", "ref": null, "commit_sha": null,
 "target": "shop.example.com", "...": "...",
 "definition": {"id": 31, "name": "dast-dev", "version": 2, "source": "project"}}
```

- **No `ref`.** A DAST scan has no branch. Leave `ref` out or send `""`; a `ref` with a value is **400**
  (`{"detail": "A DAST scan definition scans a web address, not a branch: do not send ref with it.", "field": "ref"}`),
  never ignored, so a pipeline never believes it scanned a branch. `image_ref` and `image_registry_id` are **400** too.
  `scanner`, `scope` and `semgrep_rulesets` stay refused beside any `definition`.
- **`target` is the host.** The 201 and `GET /api/v3/scans/<id>/` show the host only (no scheme, port or path) of the
  saved address, and the frozen configuration they return holds no address with a path.
- **Who may start one.** A DAST scan is for a Project's maintainers and owners and for admins and security admins. A
  token an administrator made (Integrations > API tokens) acts for staff. A token a person made for themselves (self-service)
  acts as that person on every call: one made by a developer is **403** (`This API token cannot start a DAST scan: ...`),
  and so is one whose maker has since lost the role. The `scan` scope and the Project rows decide the rest as for any scan.
- **The host list and the limits.** The Product's DAST host list (scheme, port, and for an active scan the host's active
  permission) is checked when the scan is queued (**422** when the host is not allowed) and again when it is dispatched;
  one DAST scan runs per host at a time across the installation (**409**), and one per Environment as for every scan.
  An active (attack) scan runs only when its definition was saved with that confirmation for that host; the API cannot
  override the address.

A GitLab CI job that scans the default branch with the project's `semgrep-go` definition and fails the pipeline when the
platform refuses the request:

```yaml
secops-platform-scan:
  stage: test
  image:
    name: 'curlimages/curl:8.22.0@sha256:58adaa4e8dca9c988bae2aba4ab3434a0bb2da16bbe3f92dec39ec7785166777'
    entrypoint: [""]
  script:
    - |
      set -eu
      : "${SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to an API token with the scan scope on this project.}"
      : "${SECOPS_ENVIRONMENT_ID:?Set SECOPS_ENVIRONMENT_ID to the Environment's id.}"
      SECOPS_URL="${SECOPS_URL:-https://secops.example.com}"
      DEFINITION="${SECOPS_SCAN_DEFINITION:-semgrep-go}"
      if ! response=$(printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
          -H 'Content-Type: application/json' \
          --data "{\"environment_id\": ${SECOPS_ENVIRONMENT_ID}, \"ref\": \"${CI_COMMIT_REF_NAME}\", \"definition\": \"${DEFINITION}\"}" \
          "${SECOPS_URL%/}/api/v3/scans/"); then
        printf '%s\n' "$response" >&2
        echo "The platform did not queue the scan; see the message above." >&2
        exit 1
      fi
      printf '%s\n' "$response"
```
