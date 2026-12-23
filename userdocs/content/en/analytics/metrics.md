---
title: Security metrics and grading
type: concept
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - dashboard.metrics_posture
  - dashboard.metrics_flow
  - dashboard.metrics_operations
settings:
  - GRADING_ENABLED
  - GRADE_CAP_CRITICAL
  - GRADE_CAP_HIGH
  - GRADE_CAP_MEDIUM
  - GRADE_CAP_LOW
  - GRADE_PENALTY_CRITICAL
  - GRADE_PENALTY_HIGH
  - GRADE_PENALTY_MEDIUM
  - GRADE_PENALTY_LOW
  - GRADE_PENALTY_BREACH
  - GRADE_THRESHOLD_A
  - GRADE_THRESHOLD_B
  - GRADE_THRESHOLD_C
  - GRADE_THRESHOLD_D
enabled_by:
---

# Security metrics and grading

How much risk is open, how fast it is being fixed, and whether the pipelines behind it work: three views in the **Analytics** section: **Security posture**, **Security flow** and **Operations metrics**.

## Overview {#overview}

The dashboard organizes security metrics into three views, each answering one question:

- **Security posture**: "How much risk is open right now, and where is it concentrated?"
- **Security flow**: "Are teams fixing vulnerabilities faster than new ones arrive?"
- **Operations**: "Are scans, AI reviews and review queues processing work as expected?"

Each view narrows by product and project. Security posture and Security flow also narrow by environment.

## Security posture {#posture}

Open **Analytics › Security posture** from the sidebar.

![The Security posture page with the open backlog tiles and the All time card](../img/analytics/posture.png#only-light)
![The Security posture page with the open backlog tiles and the All time card](../img/analytics/posture-dark.png#only-dark)

The posture view is a snapshot of the open backlog right now. It has no date range:

- **Open findings by severity**: open findings across Critical, High, Medium and Low.
- **Open findings needing attention first**: how many are Urgent, listed in KEV, have a high EPSS, or are past their SLA deadline.
- **Age of open findings**: open findings grouped as **Up to 30 days**, **31–60 days**, **61–90 days** and **Over 90 days**.
- **Next actions**: what to do first, such as resolving Critical findings or clearing SLA breaches.
- **Projects**: each project with its grade, severity mix, counts of open, Urgent, KEV, high EPSS and past-SLA findings, and its share of the open total.

### All time {#all-time}

Under the open-findings strips, the **All time** card answers a different question: how many findings has this installation seen since the first scan, and what became of them. It shows the date of the first finding recorded and three numbers: **Findings recorded**, **Open now** and **Closed**.

Below them, **Closed, by reason** splits the closed findings. A finding can carry several flags at once (for example fixed and also marked a false positive), so each finding is counted once, in the first of these that applies:

1. **Open now**: still open, with no flag.
2. **False positive**
3. **Duplicate**
4. **Out of scope**
5. **Awaiting-fix acceptance**: a risk accepted because the package has no fixed version yet.
6. **Risk accepted**: accepted by a person or a rule, not awaiting a fix.
7. **Fixed or no longer reported**: the scanner stopped reporting it.
8. **Closed, no reason recorded**: shown only if some finding is inactive without any of the above.

So **Findings recorded** is exactly **Open now** plus every closed line. No percentage is shown. Select any number to open the **Findings** page with the same set of findings; the list has as many rows as the number says. The card follows the page filters (product, project, environment, severity) and shows only the projects you may see. Unlike the totals above, it includes licence findings and duplicates.

## Security grade {#security-health-grade}

The grade is per project, from **A+** down to **F**. It is on by default. An admin turns it off for the whole installation under **Settings › Application › Grading › Security grade** (`GRADING_ENABLED`, default on). If grading is off for the installation, or for one project under **Inventory › Project management** (**Grading Enabled** in the project's edit window), a dash (—) is shown instead of the grade. The grade covers every severity, so it is also not shown while a severity filter is set.

- A project with no open findings gets **A+**.
- For a project with open findings, the score starts at 100 and is capped by the most severe open finding. Each cap is a setting in the same **Grading** section:
    - An open Critical finding caps the score at **Score cap with a critical finding** (`GRADE_CAP_CRITICAL`, default 40).
    - An open High finding caps it at **Score cap with a high finding** (`GRADE_CAP_HIGH`, default 60).
    - An open Medium finding caps it at **Score cap with a medium finding** (`GRADE_CAP_MEDIUM`, default 80).
    - An open Low finding caps it at **Score cap with a low finding** (`GRADE_CAP_LOW`, default 95).
- Each open finding then deducts points:
    - Critical: **Penalty per critical finding** (`GRADE_PENALTY_CRITICAL`, default 5).
    - High: **Penalty per high finding** (`GRADE_PENALTY_HIGH`, default 3).
    - Medium: **Penalty per medium finding** (`GRADE_PENALTY_MEDIUM`, default 2).
    - Low: **Penalty per low finding** (`GRADE_PENALTY_LOW`, default 1).
    - Each finding past its SLA deadline: **Penalty per SLA breach** (`GRADE_PENALTY_BREACH`, default 3).
- The score (minimum 0) maps to a letter:
    - 90 or higher: **A** (**Grade A threshold**, `GRADE_THRESHOLD_A`).
    - 75 to 89: **B** (**Grade B threshold**, `GRADE_THRESHOLD_B`).
    - 60 to 74: **C** (**Grade C threshold**, `GRADE_THRESHOLD_C`).
    - 40 to 59: **D** (**Grade D threshold**, `GRADE_THRESHOLD_D`).
    - Below 40: **F**.

The grade reflects the severity and SLA status of the findings that were found. A project with no scans, or with stale scans, can show **A+** while its risk is unmeasured.

## Security flow and MTTR {#flow}

Open **Analytics › Security flow** from the sidebar.

![The Security flow page with the period filters, the counters and the daily chart](../img/analytics/flow.png#only-light)
![The Security flow page with the period filters, the counters and the daily chart](../img/analytics/flow-dark.png#only-dark)

The flow view shows what came in and what went out over a date range of 7, 14, 30, 90 or 180 days (default 30):

- **Risk flow in the range**: new, reopened, fixed, accepted and false positive findings, and the net movement. Daily or weekly charts show the same flow.
- **Onboarding** and **Retired**: a scan stream's first import is shown as **Onboarding** instead of a rise in new findings. Closures made by the orphan-stream sweep (a stream that stopped importing) are shown as **Retired** and never count as fixes.
- **Time to fix** (MTTR): the time from discovery, or the latest reopen, to the fix, shown as **Median**, **Average** and **90th percentile**, with a comparison to the previous period of the same length.
- Rising projects: projects with more new findings in the range than in the previous period of the same length (Critical and High, unless you pick a severity). Onboarding imports do not count.

## Operations {#operations}

Open **Analytics › Operations metrics** from the sidebar. Only `admin`, `sec_admin` and the read-only `manager` can open it.

![The Operations page with the queue counters and the scan runs by scanner](../img/analytics/operations.png#only-light)
![The Operations page with the queue counters and the scan runs by scanner](../img/analytics/operations-dark.png#only-dark)

The operations view shows whether scans and reviews work and whether queues build up. The queues are as of now; scan runs and AI reviews cover the days you select (7, 14, 30 or 90):

- **Queues right now**: findings awaiting triage, risk acceptances awaiting approval and open review cases, with links to the triage, approval and review queues.
- **Scan runs by scanner**: runs, succeeded, unverified and failed counts per scanner, and the last run.
- **AI review**: reviews, confirmed, flagged and reverted counts.
- **Rejected uploads**: import and preflight calls that were refused.
- **Late streams**: scan streams that have not imported within their usual interval.
- **Risk acceptances**: acceptances that expire within 30 days or have expired.
- **Scan coverage**: environments with gaps in fresh, verified scans.

## Navigation and filter scoping {#navigation-and-filter-scoping}

- Scope filters (product, project, environment) stay when you move between **Security posture**, **Security flow** and **Operations**, as far as the target page takes them.
- Metrics filters are separate from the findings page filters. A search or severity filter set on a findings page does not change the metrics scope.
- Older bookmarks to the former metrics tabs redirect to these pages.

## See also {#see-also}

- [Findings workbench](../findings/workbench.md)
