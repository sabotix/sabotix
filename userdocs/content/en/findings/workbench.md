---
title: Findings workbench
type: how-to
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: [dashboard.all_findings]
settings: [CPE_CHECK_ENABLED, EPSS_THRESHOLD]
enabled_by:
---

# Findings workbench

Filter, search, and triage active security findings across your projects.

## Before you start

- You need a signed-in user account.
- You must have access to at least one project to see its findings. Users with the `admin`, `sec_admin` or read-only `manager` role see findings across all projects in the organisation; users without project access see an empty list.

## Steps

1. Open **Work › Findings** from the navigation sidebar. The workbench opens with your active findings backlog. The KPI strip at the top displays summary counts for **Urgent**, **Needs action**, **SLA breached**, **KEV exposed**, and **No score**.

    ![The findings workbench with the Open and All switch, the KPI strip, the filter presets and the results table](../img/findings/workbench.png#only-light)
    ![The findings workbench with the Open and All switch, the KPI strip, the filter presets and the results table](../img/findings/workbench-dark.png#only-dark)
2. Select a filter preset above the table to narrow the list in one click. Choose **All open** to see all active findings, **SLA breached** for findings that passed their resolution window, **KEV / High EPSS** for findings in CISA KEV or with EPSS scores at or above the threshold (`EPSS_THRESHOLD`, default 0.1), **Needs triage** for unreviewed findings, **Assigned to me** for projects assigned to your account, or **Advisory mismatch** for package mismatches.
3. Search and customize filters in the filter bar. Enter free text in the search input to match finding titles, CVE identifiers, affected components, file paths, descriptions and tags. A scanned file name such as `swagger-ui-5.10.3.jar` finds its finding. Set the dropdown filters for **Severity** (**Critical**, **High**, **Medium**, **Low**), **Risk** (**Urgent**, **Needs action**, **Medium**, **Low**, **No score**), **Project**, and **Tool**. The **Project** list holds only the Projects this tab lists for you.

    ![The filter bar: search, severity, More filters and Apply, numbered](../img/findings/workbench-filters.png#only-light)
    ![The filter bar: search, severity, More filters and Apply, numbered](../img/findings/workbench-filters-dark.png#only-dark)
4. Select **More filters** to reveal advanced criteria. Filter by **Age** range, **Verification** status, **False positives** (excluded by default, or view false positives only), **Advisory** verdict, **Distribution fix status** for Linux OS packages, **CPE check** results when NVD verification is active (`CPE_CHECK_ENABLED`), or linked tracker **Issue** status.

    ![The filter bar with More filters open, showing the Age filter](../img/findings/more-filters.png#only-light)
    ![The filter bar with More filters open, showing the Age filter](../img/findings/more-filters-dark.png#only-dark)
5. Select **Apply** to execute your filter query. Filters do not reload automatically while typing. Active filters appear as removable chips below the filter bar; select **Clear all** to reset them.
6. Browse and sort the results. The table displays **Severity**, **Finding**, **Project / Asset**, **Tool**, **Risk**, **SLA Status**, **Age**, and **Found Date**. Select column headers to sort on the client, or sort by **Age** to query the server by age or priority. Use the pagination controls at the bottom to move between pages.
7. Select rows to perform actions. Use individual row checkboxes or the header checkbox to **Select all** on the current page. When rows are selected, the bulk action bar appears at the bottom.

8. Above the KPI strip, **Show** switches between **Open** (the default: your active backlog) and **All, closed included**. The second one lists every finding of your projects, fixed, false positive, duplicate, out of scope or risk accepted, and the line above the table says *closed ones included*. Each closed finding carries a chip with its state, and the filters keep working. Bulk checkboxes appear only on open findings, and the bulk bar's **Select all N matching** is not offered while closed findings are listed. The **All time** card on **Analytics › Security posture**, and **Show closed findings** in the **In our environment** card of a CVE or advisory page, link here with a state filter, shown as a **State** chip you can remove.

## What happens next

- Active filters remain in your browser URL so you can bookmark or share the filtered view with team members.
- Selected findings can be updated together through bulk status changes, risk acceptances, or issue links.

## See also

- [Welcome](../index.md)
