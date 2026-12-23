---
title: CI upload health
type: how-to
audience: [developer, maintainer, owner, sec_admin, admin]
verified: 0.9.9
updated: 2026-11-21
endpoints: [ci_upload_health.uploads]
settings: [COVERAGE_FRESHNESS_DAYS]
enabled_by:
---

# CI upload health {#ci-upload-health}

If a pipeline stops sending a scanner's report, that scanner's findings go stale without any warning. The **CI upload health** page shows, for each project and scanner, whether the uploads are arriving. Select **CI upload health** under **Operations** in the sidebar.

The page lists the projects you hold a grant on. Administrators, security administrators and managers see every project. Each row is one project and one scanner. The columns are:

- **Project** and **Scanner**. A refused upload whose scanner matches no known scanner is listed as an unknown scanner. A refused upload whose project cannot be found appears as **Project not resolved**, and only administrators, security administrators and managers see those.
- **Status**: the first of these that applies to the row:
    - **Last attempt failed**: the last upload was not accepted, or the server refused an upload of this scanner in the last 7 days, after the last accepted one.
    - **Stale**: the last accepted upload is older than the scanner's limit (below).
    - **No accepted upload**: no upload of this scanner has been accepted in the project.
    - **Current**: the last accepted upload is within the limit.
- **Last accepted upload**: the date of the last accepted import.
- **Last attempt**: what the last upload did. **Accepted** means the server took the report. An SBOM upload, which does not show that a vulnerability scan ran, still counts as accepted, and its last attempt reads **Accepted (inventory only)**. **Accepted, before completeness checks** marks an upload from before the dashboard checked whether a report was complete. **Not the format of this scanner**, **Scan did not finish** and **Could not be verified** mean the report was not taken as a finished scan.
- The uploads column: the number of imports the dashboard recorded for the row in the last 30 days.
- The refusals column: the number of refused uploads in the last 7 days, and in the last 30 days.
- **Last refusal**: the status and code the server gave for the latest refusal, with its date, environment and detail. Administrators, security administrators and managers also see **All refused uploads**, which opens the list of refused uploads on the Operations page.

A row shows "Stale after N days" under its scanner, with its own limit. The limit is 7 days for Gitleaks, Trivy, Dependency-Check, CycloneDX SBOM and Semgrep, and 30 days for ZAP and Fortify. Any other scanner uses the freshness setting of the [scan coverage](../projects/scan-coverage.md) page, which is 30 days by default.

To narrow the list, choose a **Project** or a **Scanner**, or tick **Only problems** for the rows that are not current or whose scan stream is late. Select **Apply**, and **Clear** to show everything again. The rows are sorted with the worst status first.

A refused upload is kept for 30 days. A project that has never uploaded and never been refused has no row. When a row shows a problem, start with the **Last refusal** detail, the reason the server gave, then check the pipeline that sends that scanner, for example with the wizard in [Getting scans in](getting-scans-in.md#using-the-ci-wizard).

## See also {#see-also}

- [Getting scans in](getting-scans-in.md)
- [Scan coverage](../projects/scan-coverage.md)
