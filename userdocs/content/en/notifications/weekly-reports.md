---
title: Weekly reports
type: concept
audience: [sec_admin, admin]
verified: 0.9.19
updated: 2026-12-24
endpoints:
  - config.test_manager_report
  - config.send_manager_report_now
  - dashboard.secadmin_brief
settings:
  - MANAGER_REPORT_RECIPIENTS
  - ENABLE_DEV_REPORTS
  - WEEKLY_MANAGER_REPORT_DAY
  - WEEKLY_MANAGER_REPORT_TIME
  - WEEKLY_DEVELOPER_REPORT_DAY
  - WEEKLY_DEVELOPER_REPORT_TIME
enabled_by:
---

# Weekly reports

Two weekly e-mails go out on a schedule: a PDF for managers and a PDF for each developer.

## How it works

The scheduler checks every five minutes whether a weekly report is due:

- Manager report: one PDF, e-mailed to the addresses in **Weekly report recipients** (`MANAGER_REPORT_RECIPIENTS`) and to every account with the `manager` role. Deactivated accounts and people whose general setting under **Profile › E-mail notifications** refuses reports are left out. Nothing is sent when no recipient remains.
- Developer report: one PDF per person, e-mailed only while **Weekly developer reports** (`ENABLE_DEV_REPORTS`) is on. It is off by default. Everyone who holds developer access or higher on a project gets a report on their projects; projects marked out of development are left out. A `manager` account gets only the manager report.
- Language: each recipient gets the report in the language of their account. An address with no account, or an account with no language chosen, gets the installation's default language.
- Once a week: each report is sent once per week, in the hour after its time. If the scheduler was not running for that whole hour, the report waits for next week.
- Application mode: e-mails are sent only while **Application mode** is production. In any other mode the reports are generated and the sending is logged as suppressed.

## Executive manager PDF report

The PDF has five sections:

1. **Executive Summary**: open critical findings, the net change this week, findings past their SLA deadline, the severity breakdown and the weekly highlights.
2. **Global Metrics & Weekly Activity**: finding counts, the new and fixed findings of the last 10 weeks as a chart, and this week's new, fixed and SLA breach figures.
3. **Top Improvers**: the projects with the highest mitigation rate, and a top-five leaderboard.
4. **Needs Attention**: the projects with the most active findings (with their critical, high and SLA breach counts), and the leaderboard entries that need improving.
5. **Dashboard User Activity**: accounts by last sign-in, active and quiet.

An `admin` can look at the PDF at any time on the Mail settings page with **Preview Report**, or send it at once with **Send Now**.

## Developer security report

The PDF has two parts:

- **Action Required: SLA Breaches & Warnings**: findings that have breached their SLA or will breach within the next 7 days. Most severe first, then oldest.
- **Active Vulnerabilities Inventory**: the open findings on the person's projects, most severe first.

Each part shows at most 100 rows and says how many there are in all.

## Relation to the weekly brief

**Work › Weekly brief** (`/brief`, for `admin`, `sec_admin` and `manager`) is a live page with cards such as **Active Total** and **Avg MTTR** and charts such as **Remediation vs. Discovery Trend** and **SLA Compliance Trend**. It is its own page and not a copy of the PDF. See [Home pages](../start/home-pages.md#weekly-brief).

## Configuring recipients and schedule

Only an `admin` can change these. Open **Integrations › Mail**:

![The Weekly Reports tab of the mail settings](../img/notifications/weekly-report-settings.png#only-light)
![The Weekly Reports tab of the mail settings](../img/notifications/weekly-report-settings-dark.png#only-dark)

1. Under **Weekly Reports**, enter **Weekly report recipients** (`MANAGER_REPORT_RECIPIENTS`) as e-mail addresses.
2. Turn **Weekly developer reports** (`ENABLE_DEV_REPORTS`) on or off.
3. Under **Weekly report schedule**, set the timing:
   - **Manager report day** (`WEEKLY_MANAGER_REPORT_DAY`) and **Manager report time** (`WEEKLY_MANAGER_REPORT_TIME`). The default is Monday 05:00.
   - **Developer report day** (`WEEKLY_DEVELOPER_REPORT_DAY`) and **Developer report time** (`WEEKLY_DEVELOPER_REPORT_TIME`). The default is Monday 08:00.
4. Times are 24-hour Turkey time (Europe/Istanbul, UTC+3). A change applies at the next five-minute check, without a restart. If this week's report has not gone out yet, it goes at the new time when that is still ahead or less than an hour past; otherwise the change starts next week.

## See also

- [Scan reports](scan-reports.md)
- [Home pages](../start/home-pages.md)
- [Settings reference](../administration/settings.md)
