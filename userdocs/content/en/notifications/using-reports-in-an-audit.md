---
title: Using reports in an audit
type: concept
audience: [owner, sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [reports.scan_report_new, reports.scan_report_delta_new, reports.scan_project_report_new, reports.scan_portfolio_report_new, reports.scan_evidence_pack_new, reports.scan_report_verify]
settings: []
enabled_by:
---

# Using reports in an audit

A scan report is evidence of the vulnerability scanning you did and of how you handled the findings. It is one piece of evidence for an auditor, not an audit result.

## What a report is evidence for {#what-a-report-is-evidence-for}

The report forms show the same list in the **What you get** panel, and the compliance mapping appendix prints it. The report is the evidence; the appendix does not claim that a requirement is met.

![The What you get panel of a report form](../img/reports/what-you-get.png#only-light)
![The What you get panel of a report form](../img/reports/what-you-get-dark.png#only-dark)

| Standard | Control | What the report gives | What the auditor still checks |
|---|---|---|---|
| ISO/IEC 27001:2022 | A.8.8 Management of technical vulnerabilities | The findings of the listed scanners, their severity and their state, on the listed dates. | That scanning covers the systems in your scope, and that you act on what it finds. |
| ISO/IEC 27001:2022 | A.8.25 to A.8.28 | With the compliance mapping appendix, the findings related to each control, by their OWASP Top 10 2025 category. The mapping is informative. | Your secure development practice, which a scan does not show. |
| ISO/IEC 27001:2022 | A.8.29 Security testing in development and acceptance | A record that automated security scans ran, with scanner and version. | That the tests happen at the stages your process names. |
| PCI DSS v4.0.1 | 11.3.1 Internal vulnerability scans | A record of one internal scan point. | The interval the standard sets and the dates of each scan in the period. |
| PCI DSS v4.0.1 | 6.3.1 Vulnerabilities are identified and risk-ranked | Each finding with its severity and risk level. | Your ranking method and your own sources of vulnerability information. |
| SOC 2 | CC7.1 | A dated record of vulnerability monitoring. | That monitoring continued through the whole audit period. |
| NIST SP 800-53 Rev. 5 | RA-5 and SI-2 | The scan record, and which findings are open, fixed, accepted or false positives. | Timeliness of fixes against your own policy. |
| KVKK (Law No. 6698) | Article 12 | A record of one technical measure, vulnerability scanning. | The other technical and administrative measures. |

## What a report is not {#what-a-report-is-not}

A report is not:

- an ISO/IEC 27001 certification, or proof that a management system or a standard is met;
- a PCI DSS ASV external scan (11.3.2), which only an approved scanning vendor can perform;
- a penetration test (PCI DSS 11.4), or an independent test that a regulator requires;
- a qualified electronic seal.

Section 1.3, **How this report supports an audit**, says the same in every PDF and Word report. A CSV file has no such section.

## What section 1.2 tells the auditor {#scope-and-method}

Section 1.2, **Scope and methodology**, lists:

- the environments in the report and, for each, its scanners with versions and the date of the last scan;
- the categories of scan that have no current scan, with the reason, as [Scan coverage](../projects/scan-coverage.md) gives it;
- the fixed method text: findings come from automated scanners and the report does not state that a person verified them; AI review can reopen a finding whose decision it finds unsupported and never closes one; a finding leaves the open state by a person's decision, by an automatic rule an administrator turned on, or when a later scan no longer reports it.

Read it before you hand a report over. A gap listed there is a gap the auditor will see.

## Origin and integrity {#origin-and-integrity}

- **Sealed PDF:** when an administrator has set a signing certificate, every PDF is sealed with your organisation's own certificate. The seal shows that your organisation issued the file and that it has not changed since. It is not a qualified electronic seal, so an auditor who requires one will not accept it as one.
- **No certificate set:** the PDF is not sealed. Its SHA-256 is still stored with the report number, so the file can be checked, but that shows only that it is as issued, not who issued it.
- **Word and CSV:** these are editable copies and are never sealed. Give the auditor the PDF.
- **Checking a file:** under **Verify a report**, enter the report number and the file. See [Scan reports](scan-reports.md#verify) and [the seal](scan-reports.md#electronic-seal).

## One moment, not a period {#one-moment-not-a-period}

A report shows the state at the time it was made. For an audit period, use **Schedule report** so that a report is made every week or every month. Each report has its own number and data snapshot, and you can show them in order. See [Scheduled reports](scan-reports.md#schedules). To hand over a whole period at once, use [the evidence pack](#evidence-pack).

## The evidence pack {#evidence-pack}

When an auditor asks about a period rather than a moment, request an **evidence pack**: one zip file for the products, projects and environments you choose and a period of up to 400 days. It collects what the reports and the dashboard already record; it does not make new scan reports.

![The evidence pack form](../img/reports/evidence-pack-form.png#only-light)
![The evidence pack form](../img/reports/evidence-pack-form-dark.png#only-dark)

**Request it.** Choose **Report** > **Evidence pack** on a project page, **Evidence pack** on a product page, or **New evidence pack** under **Scan reports**. Tick a product for all its projects, a project for all its environments, or single environments; the ticks add up. Set the first and the last day. Days are UTC and both ends are included. The pack is made in the background and you get an e-mail with a link to its page, where you download it. As with reports, only a few of your requests can wait at the same time.

**Who can.** An administrator, a security administrator, or the owner of every project in the scope. The form lists only the projects you own, and a product only when you own all of its projects. A manager cannot request or open a pack.

**What is inside.**

| File | What it holds |
|---|---|
| `reports/` | The PDF reports of the scope whose file was generated in the period, as they were issued. A report whose file was removed under the retention policy is not in the zip; the manifest says so and keeps its hash. |
| `coverage.csv` | For each environment and scan category: the successful scans in the period, the first and the last, and the state at the end, with the reason when it is not current. |
| `sla.csv` | By severity: findings opened, closed, closed within the SLA, closed after the deadline, and overdue at the end of the period. |
| `risk_acceptances.csv` | Risk acceptances requested, decided or in force in the period: who requested and who decided, when, origin, status, expiry, and how many findings. The proof text is not included. |
| `false_positives.csv` | False positive decisions given or withdrawn in the period, with the justification and who decided. |
| `audit_log.csv` | The recorded actions on the scope in the period: time, actor name and role, action and detail. |
| `control_mapping.pdf` | Which controls these files can be used as evidence for, in our words. It is not a statement of compliance. |
| `manifest.pdf` and `manifest.json` | The pack number, the scope, the period, who asked, and the name, size and SHA-256 of every file. Environments with no report in the period are listed. |

**Seal and checking.** `manifest.pdf` is sealed like a report PDF: with your organisation's certificate when one is set, with a time stamp when a time stamp server answers. It is not a qualified electronic seal. The zip itself is not sealed; its SHA-256 is stored with the pack number, so **Verify a report** checks a copy of the zip by the pack number and the file. See [the seal](scan-reports.md#electronic-seal).

**People in the pack.** The pack names people by name and role: who requested, approved or decided, and who acted in the audit log. It holds no e-mail address, IP address or identity number. Downloading a pack is recorded in the audit log, so share it only with those who need it.

**Limits and retention.** A pack is at most 100 MB, 200 reports and 50,000 audit log rows. A larger scope is refused with a hint to narrow the period or the scope. The zip is kept as long as report files are; after that its page keeps the list of files and the SHA-256, and the download says the file was removed.

## Before you hand a report over {#handing-it-over}

1. Request the PDF from the **Report** menu of the project page, or with **Product report** on the product page.
2. Read sections 1.2 and 1.3, and decide whether the scope fits the audit.
3. Include the detail section if the auditor will ask who accepted a risk or marked a false positive, and when. An environment report lists the decision, the person and the reason there; a project or product report only counts them. See [Risk acceptance](../governance/risk-acceptance.md).
4. Give the auditor the PDF, the report number and the verification address.

## See also {#see-also}

- [Scan reports](scan-reports.md)
- [Scan coverage](../projects/scan-coverage.md)
- [Risk acceptance](../governance/risk-acceptance.md)
