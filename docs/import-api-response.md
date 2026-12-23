# Import/reimport response IDs

`POST /api/v2/import-scan/` and `POST /api/v2/reimport-scan/` return:

| Field | Meaning |
|---|---|
| `test` | Imported native test ID |
| `product` | NativeProject ID (the project in the dashboard URL) |
| `environment_id` | NativeEnvironment ID; preferred field for new consumers |
| `engagement` | Compatibility alias of `environment_id`, never a legacy engagement FK |

For example, ID fields from a response can be:

```json
{"test": 3269, "product": 94, "engagement": 163, "environment_id": 163}
```

The full response also retains `statistics`, `scan_status` and `diagnostics`.
The environment filter URL for this example is `/project/94?engagement_id=163`.
The query parameter's historical spelling does not change its environment-ID meaning.

Previously, environments with a legacy engagement FK returned that different
ID (e.g. 188) in `engagement`, while newer environments returned their own ID.
Consumers relying on the legacy ID should migrate to `environment_id`; do not
look it up through the legacy `/api/v2/engagements/` collection. The input
`engagement_name`/`project_name` naming compatibility is unchanged. No existing
scan records need moving, and no database migration is required.

Local CI template inspection (2026-09-07): upload curl jobs in ci-cd-templates
send `engagement_name` and print the response; no extraction of the response's
`engagement` field was found in the YAML templates. No template repository was
modified. Independently maintained API consumers may still need adjustment.

## Project exclusion response

Authentication and the token's `import` scope are necessary but do not bypass
project policy. If the resolved Project belongs to a portfolio named in
`EXCLUDED_TYPES` and its current Project name is not in `INCLUDED_PROJECTS`,
both endpoints return HTTP `403` before accepting the report:

```json
{
  "success": false,
  "code": "project_excluded",
  "error": "Project is excluded by policy and does not accept scan imports.",
  "project_name": "example-project",
  "portfolio_name": "Research and Development",
  "reason_code": "portfolio_excluded"
}
```

Treat `project_excluded` as a persistent configuration rejection, not a
transient upload error: automatic retries cannot succeed until an administrator
removes the portfolio from `EXCLUDED_TYPES` or adds the Project's current name
to `INCLUDED_PROJECTS`. A historical Project name does not grant the exception,
and supplying a different `product_type_name` does not move or bypass an
existing excluded Project. Rejected requests do not create or modify Project,
Environment, Test, import, or Finding records.

## Moving a Project with `product_type_name` (v2)

A v2 import that names a different `product_type_name` than the one the existing
Project is in re-parents the Project. A token that is scoped to projects or
portfolios needs access on both ends: the destination portfolio (a row for it, or an
all-projects token; a portfolio that does not exist yet needs the latter) and the
Project's current portfolio (a row for that portfolio, or an all-projects token;
a row for the Project alone does not cover it). Without the destination the
response is HTTP `403` with `Token may import into this project but not move it
to that portfolio (product_type_name).`. Without the current portfolio it is
HTTP `403` with `Token may import into this project but is not scoped to the
portfolio it is in now, so it cannot move it out of that portfolio.`, recorded as
upload rejection `project_move_out`. Either way the Project stays where it is and
nothing is written. A Project in no portfolio has nothing to leave, so the
destination alone decides. Omitting `product_type_name`, or sending the current
one, is no move. API v3 never moves a Project (a Project under another Product is
a `409`).

## What a report may close (`statistics.findings_closed`)

A reimport with `close_old_findings=true` may only close findings in the scan
classes the run **vouches for**. Two things grant that authority, and the
declared one wins:

**1. The declared scope — `scan_scope` (preferred).** The caller states which
scanners the job actually ran:

```
scan_scope=vuln                 # vulnerability/package/OS findings only
scan_scope=license              # licence findings only
scan_scope=vuln,license,secret  # exactly these classes
```

Accepted names are Trivy's own `--scanners` vocabulary (`vuln`, `license`,
`secret`, `config`, `misconfig`) and the long forms (`vulnerability`, `licence`,
`misconfiguration`); `rbac`, the `trivy k8s` scanner, names misconfigurations
too (PARSE-12). Order does not matter. An unrecognized token is ignored —
and logged — so a typo narrows what gets closed, never widens it; a declaration
that names nothing recognized closes nothing, and so does an empty one
(`-F scan_scope=""`): that is a declaration of no classes, not an absent field.

**2. The report's own finding arrays**, when no scope is declared. For Trivy —
the one parser that scans several unrelated things — the class is read from the
arrays the report carries:

| Report carries | Vouches for | May close |
|---|---|---|
| `Vulnerabilities` | vulnerabilities | package/OS vulnerability findings |
| `Licenses` | licences | licence findings |
| `Secrets` | secrets | secret findings |
| `Misconfigurations` / `MisconfSummary` | misconfigurations | misconfiguration findings |

Trivy writes its arrays with `omitempty`, so a clean vulnerability scan and a
licence-only scan are both "no `Vulnerabilities` key": the file cannot say which
scanners ran. The inference (`services/parsers/trivy.py::_scanned_classes`,
FDI-R6) therefore reads it as follows:

- **Licence evidence present** (a `Licenses` array, or a result with `Class:
  license` / `license-file`): the job asked for licences, so it is not a default
  run. Only the classes the report itself shows are claimed; a licence-only
  report never closes vulnerabilities.
- **No licence evidence**: Trivy's default run, vulnerability + secret, plus any
  other class the report shows. A clean report (`"Results": null`,
  `"Results": []`, or targets carrying only `Packages`) closes vulnerability and
  secret findings and leaves licence findings open, since a default run never
  looked at licences.
- **A `trivy k8s` cluster report** (PARSE-12) is read the same way, with one
  difference: it claims `vulnerability` only when at least one resource has an
  image result, a result of `Class` `os-pkgs` or `lang-pkgs` (a clean image still
  lists its packages). A `--skip-images` run, or one whose `--scanners` leave the
  images alone (`misconfig,rbac`), scanned no image and so closes no
  vulnerability. It still claims secrets by default.

What the inference cannot tell apart: an undeclared `--scanners license` run
that found nothing (lockfile projects write no `Licenses`) and a `--scanners
secret` run both look like a default run. Such jobs must declare `scan_scope`,
which always wins over the inference.

`Packages` is deliberately **not** a class signal. It is an enumeration
(`--list-all-pkgs`), and `trivy --scanners license --list-all-pkgs` writes it
next to `Licenses` — so counting it as "the vulnerability scanner ran" would
re-open exactly the hole above.

`scan_scope` is also part of the run's identity for the retry/idempotency check:
the same artifact, commit and build re-sent with a *different* scope is a
different operation, while the same classes declared in a different order are
the same one. An absent scope (infer from the report) and an empty one (close
nothing) are different operations as well (`tests/test_fdi_scope_probes.py`).

Parsers other than Trivy make no class claim at all (a single-class tool cannot
mix classes), and their close behaviour is unchanged.

## ZAP DAST evidence

ZAP alert instances retain a bounded, structured `dast_evidence` object on the
finding: `uri`, `method`, `param`, `attack`, `evidence`, and alert-level
`otherinfo`. Reimport replaces that snapshot on the existing finding; these
fields do not participate in the stable ZAP dedup identity. The detail page
renders every value as escaped text and does not store a response body. URI is
limited to 2,048 characters, parameter to 256, attack to 2,000, and evidence
and additional context to 4,000 each. There is no Nuclei report parser in this
repository, so structured Nuclei request evidence remains outside this change.

## Licence findings

`trivy --scanners license` results are imported as findings (FDI-08):

| Field | Source |
|---|---|
| `title` | `"<Name> license in <PkgName>"` |
| `component_name` / `component_version` | `PkgName`; the version from the same target's `Packages` entry, when the scan enumerated them |
| `file_path` | `FilePath`, else `Target` |
| `severity` | Trivy's `Severity` for the licence |
| `license_category` | Trivy's `Category` (`forbidden`, `restricted`, `reciprocal`, `notice`, `permissive`, `unencumbered`, `unknown`) |
| `license_confidence` | Trivy's `Confidence` |
| dedup identity | `license\|<Target>\|<PkgName>\|<Name>` — the version is deliberately excluded, so a version bump that leaves the licence alone is the same finding, while a licence change is a new one |

Licence findings are not vulnerabilities (FDI-00 Decision 7): they carry no CVE,
are excluded from EPSS/KEV enrichment, AI review, No-Fix auto-RA and SLA
deadlines, and are reported under the `license` classification.
