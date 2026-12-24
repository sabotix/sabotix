---
title: Scan reports
type: how-to
audience: [owner, sec_admin, admin]
verified: 0.9.19
updated: 2026-12-24
endpoints: [reports.scan_reports, reports.scan_report_new, reports.scan_report_schedules, reports.scan_report_delta_new, reports.scan_report_verify]
settings: [SCAN_REPORT_FILE_RETENTION_DAYS, SCAN_REPORT_KEEP_LATEST, SCAN_REPORT_TSA_URL]
enabled_by:
---

# Scan reports

Generate, schedule, compare, and verify scan reports across environments, projects, and products.

## Before you start {#before-you-start}

- You must hold the **Owner** access level on the target project or product, or hold the global `admin` or `sec_admin` role.
- Developers, maintainers, and viewers cannot generate or download scan reports.

## Who can generate and download {#who-can-generate-and-download}

Access to scan reports follows project governance:

- **Administrators and security admins** (`admin` and `sec_admin`): can request, view, and download scan reports across all projects and products.
- **Project owners**: can generate and download reports for the projects they own (through direct project grants, operational team assignments, or product ownership).
- **Product reports**: a product report can be requested by someone with the owner level on the product itself, or by someone who is owner of every project it covers.
- **History scope**: the reports list shows the reports of projects where you hold owner authority, and the product reports you may open.

![The Scan reports list](../img/reports/scan-list.png#only-light)
![The Scan reports list](../img/reports/scan-list-dark.png#only-dark)

## Requesting a report {#request}

Create a report for a specific environment:

1. Open your project page and locate the **Environments** card. Select **Generate report** for the environment you wish to document (or select **Report** on an individual scan run).

    ![The form for a new scan report](../img/reports/new-report.png#only-light)
    ![The form for a new scan report](../img/reports/new-report-dark.png#only-dark)
2. Choose your report scope: select all scanners, the current environment state, or a specific scan run. Each scan stream appears once, with its newest run and the runs it covers. Older streams are marked.
3. Select finding states to include: open, fixed, risk accepted, false positive, or out of scope.
4. Set the minimum severity threshold and report format (PDF, Word DOCX, or CSV).
5. Choose optional sections: include finding descriptions and remediation steps, the scanner command-line appendix, or the compliance mapping appendix (covering PCI DSS v4.0.1 and ISO/IEC 27001:2022 Annex A controls).
6. Specify report metadata: select the document language, a classification label (defaults to *Confidential*), the target audience name, and a custom title.
7. Submit the request. The report is queued for background generation. The report page indicates status (*Queued*, *Generating*, *Ready* or *Failed*) and refreshes automatically.
8. When the report is ready, you receive an email containing a link to view and download the document in the dashboard. The email contains no attachments and discloses no finding details.

## Formats and limits {#formats-and-limits}

Scan reports are available in three formats:

- PDF: the complete document, including cover page (each scanner once, with its version when known), document control metadata, executive summaries, severity breakdowns, finding tables, and appendices. The **Reviewed by** and **Approved by** fields are signed by hand on the printed report. PDFs open directly in the browser and can be sealed electronically.
- Word (DOCX): the same report as an editable document.
- CSV: a tabular export for spreadsheets. Characters that a spreadsheet could run as a formula are prefixed so that they stay text.

Dependency findings map to OWASP Top 10 2025 A03, Software Supply Chain Failures.

System limits apply across all report requests:

- An environment's PDF report lists up to 20,000 findings; above 2,500 the list moves to **Appendix D** at the end of the document. Word documents and comparison reports list up to 2,500 findings, and CSV exports up to 20,000.
- A project or product report covers at most 40 environments and 20,000 findings.
- Detailed finding descriptions and recommendations cover the 300 most severe findings in PDF and Word formats; CSV exports include description text for every row.
- Maximum generated file size is 25 MB.
- Each user can have at most 3 reports queued or generating concurrently, and submit at most 3 generation requests per minute.

## Scheduled reports {#schedules}

Automate routine report generation for ongoing monitoring:

![The form for a new report schedule](../img/reports/schedule-form.png#only-light)
![The form for a new report schedule](../img/reports/schedule-form-dark.png#only-dark)

1. Open **Analytics › Report schedules** from the navigation sidebar, or choose **Report** > **Schedule report** on a project page.
2. Select the cadence: weekly on a chosen weekday, or monthly on a specific calendar day (days 1 through 28).
3. Configure the scanner stream and reporting options. Scheduled reports always evaluate either the latest scanner runs or the environment current state.
4. Review recipients. Scheduled delivery emails are sent only to project owners and the user who configured the schedule, unless their own setting for the project refuses **Reports**. See [E-mail notifications](../you/my-preferences.md#email-notifications).
5. If the scan findings have not changed since the last scheduled run, the generation job marks the report as *Unchanged* and directs recipients to the existing document rather than duplicating files.
6. Select **Run now** from the schedules list to immediately queue a run of a schedule without altering its next automated execution date.

## Comparison reports {#comparison}

Highlight progress between two assessment milestones:

1. Choose **Report** > **Compare** on a project page, select **Compare** on a run in the import history, or select **Compare with a later run** on an existing report page.
2. Define the baseline point (an earlier report or scan run) and the target point (a later run or current data).
3. Generate the report to review changes categorized into five groups:
    - **New**: Vulnerabilities introduced or reopened since the baseline.
    - **Fixed**: Vulnerabilities resolved since the baseline.
    - **Changed status**: Findings accepted as risk or marked as false positives.
    - **Ongoing**: Unresolved vulnerabilities persisting across both points.
    - **Not seen, not closed**: Findings that are in the baseline, were not seen in the target, and are not closed.

## Verifying a report {#verify}

Verify the authenticity and integrity of a scan report document:

![The report verification page](../img/reports/verify.png#only-light)
![The report verification page](../img/reports/verify-dark.png#only-dark)

1. Open **Analytics › Scan reports** from the sidebar and choose **Verify a report**.
2. Enter the report number (such as `SR-2026-000123`) and upload the document file, or calculate and paste its SHA-256 checksum.
3. The verification service checks the file hash against the cryptographic digest recorded when the report was issued.
4. If the file matches, the page says so and names the report's project and environment when you may open that report. For a sealed PDF it also shows the signer and the time of the seal. The issue date, file SHA-256 and data snapshot SHA-256 are on the report page.

## Electronic seal {#electronic-seal}

Organizations can cryptographically seal generated PDF reports:

- **PAdES certification signature**: when an administrator configures a signing certificate (`.p12`/`.pfx`) under **Integrations › Mail**, section **Electronic seal** (admin only), all generated PDF reports receive an electronic seal proving organizational origin and document integrity.
- **Time stamping**: if an RFC 3161 time stamp server is set under **Integrations › Mail › Scan reports › Time stamp server (TSA)** (`SCAN_REPORT_TSA_URL`, default empty; admin only), reports receive an independent trusted timestamp (PAdES B-T).
- **Format restriction**: only PDF documents are sealed. Word and CSV exports are editable files and remain unsealed.

## Retention and file lifecycle {#retention-and-file-lifecycle}

Manage report storage according to compliance policies:

- A report file is kept for 90 days after it was generated; the nightly maintenance then removes it. Administrators change this under **Integrations › Mail › Scan reports › Keep report files for (days)** (`SCAN_REPORT_FILE_RETENTION_DAYS`, default 90): a value between 30 and 3650 sets the number of days, and 0 keeps every file indefinitely.
- The latest files of each report are never removed for their age. Under **Always keep the latest report files (per report)** (`SCAN_REPORT_KEEP_LATEST`, default 3, from 0 to 50; 0 keeps none back) an administrator sets how many. "Each report" means one environment and scanner stream, the comparison reports of one environment, one project, one portfolio, one report schedule, or one evidence pack scope (the same projects and environments), counted separately for each file format and by the time the file was generated. A file that was already removed does not count.
- Purging removes only the physical document file. Report metadata, report numbers, SHA-256 digests, and audit records remain permanently in the database so past issuances can always be verified.
- Attempting to download a purged report returns a notification that the file has reached its retention limit, while allowing you to generate a new revision from current data.

## See also {#see-also}

- [Sign in and first look](../start/sign-in-and-first-look.md)
- [Products and projects](../projects/concepts.md)
- [Risk acceptance](../governance/risk-acceptance.md)
