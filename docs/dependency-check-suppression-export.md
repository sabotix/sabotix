# Dependency-Check PyPI suppression export

Project → **Suppressions XML** downloads package/CVE rules from ADV-03
verdicts. The equivalent authenticated endpoint is
`GET /project/<project_id>/suppression.xml` (also `/products/<project_id>/suppression.xml`).
The export is audited as `export_suppression`, carries no-store headers and
uses the existing project-viewer policy. That policy includes baseline viewer
access for authenticated users without an explicit membership; excluded
portfolios remain unavailable unless their project is explicitly included.

## What is exported

- A stored PyPI `mismatch` whose CVE and normalized package still match the
  finding, and whose current **local** advisory records still support mismatch.
- One rule for each canonical PyPI package/CVE pair within the selected project.
  Rules include the advisory IDs, current advisory package names, finding IDs,
  UTC generation date and same-scan/same-CVE counterpart finding IDs. Missing
  counterparts are explicit: a mismatch does not prove absence of risk.
- Previously triaged findings are retained by default so the next scan does
  not recreate the same noise. `active_only=True` in the service API uses the
  shared robust-active filter; the download uses the default.

Match, undecided, missing evidence, malformed identity, non-CVE IDs, other
ecosystems and stale snapshots never produce rules. A conflicting verdict or
human `disagree` for the same pair vetoes that pair. Export does not change
findings, verdicts, FP decisions, CI files or automation settings, and never
fetches advisory data from the network.

The XML uses schema 1.3, a versioned PyPI package URL regex and an exact CVE.
It never suppresses an entire CPE, severity band or every vulnerability of a
package. PyPI `-`, `_` and `.` runs normalize together; a parent or sibling
package is a different selector. Metadata is XML-escaped, not interpolated
into CDATA. A dependency without a PyPI PURL will not match; inspect the pilot
report's identifiers before adopting the file.

The official [Dependency-Check suppression documentation](https://dependency-check.github.io/DependencyCheck/general/suppression.html)
describes PURL selectors and exact CVE rules. The [1.3 schema](https://dependency-check.github.io/DependencyCheck/dependency-suppression.1.3.xsd)
is vendored in the tests for offline validation. A local probe also uses the
actual Dependency-Check 12.1.8 parser and rule engine; that version is a tested
compatibility target, not an assertion about the version in any project CI.

## Pilot procedure

1. Identify the project/environment, repo commit, resolved CI configuration,
   scanner job, image digest and `dependency-check --version`. Record the
   advisory data snapshot and scan scope as well.
2. Download and review that project's XML. Keep its SHA-256 and generation
   time with the evidence. Confirm that the advisory's real named package
   remains covered by the scan.
3. On the same repo commit and vulnerability database snapshot, have the repo
   owner run the existing DC job once without the file, then once with
   `--suppression /path/to/suppression.xml`. Keep all other settings identical.
   The owner controls any CI change; this dashboard does not publish the file
   to repositories.
4. Compare dependency PURLs and CVEs in both JSON reports. Targeted wrapper
   pairs should disappear from the active findings; parent-package CVEs,
   unrelated CVEs and other ecosystems must remain. Scanner errors, zero
   coverage or incomplete reports are failures, not a clean pilot.
5. Import both reports into the designated pilot environment/stream, preserving
   original report timestamps, build IDs and import IDs. ADV-07 records the
   dated before/after mismatch count for the subsequent CI import. Suppression
   alone does not close previously imported findings; the existing import
   completeness and close-old policy still controls that lifecycle.

No real pilot repo/job has yet been identified for this continuation, so these
last acceptance checks remain open. Removing the CI suppression argument rolls
back source suppression; future exports reflect local advisory corrections,
but an already downloaded file must be regenerated and reviewed separately.

## OSV option for Python

Recommendation for the pilot: compare OSV against the same resolved Python
lockfile alongside the existing DC run before deciding on CI migration.
OSV uses package ecosystem/name/version evidence and therefore avoids the
particular CPE alias collapse this task addresses. This does not prove complete
coverage of all dependencies, advisories or non-Python assets.

The [current OSV manifest documentation](https://google.github.io/osv-scanner/supported-languages-and-lockfiles/)
recommends resolved lockfiles or pinned manifests. Verify support against the
chosen scanner version: the repository's manual-scan default is **v1.9.1**,
whose [versioned usage guide](https://raw.githubusercontent.com/google/osv-scanner/v1.9.1/docs/usage.md)
includes explicit requirements-file scanning. Do not assume current v2 CLI
syntax or all current formats work with that default.

Manual-scan-05 already supplies an OSV parser/runner, and is accepted. No second
adapter is needed. Before the pilot, confirm the actual digest, enabled
scanner selection and manifest scope. The existing runner treats a findings
exit code as a successful scan with findings; operational failures remain
failures. For restricted networks use the approved local advisory database
and offline mode, with its update owner and freshness recorded. OSV's
[offline documentation](https://google.github.io/osv-scanner/usage/offline-mode/)
explains that offline scans require a pre-existing database. This task changes
no egress setting, scanner toggle or CI pipeline.
