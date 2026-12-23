---
title: Triage queue and My queue
type: how-to
audience: [developer, maintainer, owner, sec_admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [dashboard.triage_queue, dashboard.my_queue]
settings: []
enabled_by:
---

# Triage queue and My queue

Focus your vulnerability management workflows on findings requiring assessment across maintained projects or assigned portfolios.

## Before you start

- You need a signed-in account with access to projects or assigned portfolios.
- The Triage queue lists the projects where you are **Maintainer** or **Owner**; administrators and security administrators see every project. Changing a finding's status needs **Developer** access on the project.
- The read-only `manager` role has no queue.

## Queue scopes and tabs {#queue-scopes-and-tabs}

The workbench header provides three segmented views sharing a unified filter bar, KPI summary strip, and column layout:

- **All findings**: Displays findings across all projects you have permission to view.
- **Triage queue**: Restricts findings to projects where your account holds **Maintainer** or **Owner** access levels.
- **My queue**: Restricts findings to projects assigned to your account through direct project membership, team assignments, or parent product portfolio access.

## Triage queue {#triage-queue}

Review new and high-priority vulnerabilities across projects you maintain:

![The Triage queue with the findings that need a first look](../img/findings/triage.png#only-light)
![The Triage queue with the findings that need a first look](../img/findings/triage-dark.png#only-dark)

1. Open the **Triage queue** tab on the findings workbench (administrators, security administrators and product owners also have **Work › Triage queue** in the sidebar).
2. Check your project scope. The queue automatically scopes its query to projects where you hold maintainer or owner privileges. Administrators and security administrators see findings across all projects. If you do not hold triage privileges on any project, an empty queue notice appears.
3. Review finding priority order. The queue uses the workbench's default order, highest priority first; select **Needs triage** to see only unverified findings, findings under review and urgent ones.
4. Prioritise using presets above the table. Select **SLA breached** to address overdue findings first, then select **KEV / High EPSS** to focus on vulnerabilities catalogued in CISA KEV or carrying elevated exploitation probability scores. The bar also offers **All open**, **Assigned to me** and **Advisory mismatch**.
5. Take action on findings. Select **Details** to open the full vulnerability profile, or, on narrow screens, use the **FP** and **RA** buttons on each card to mark a false positive or request risk acceptance. Select checkboxes to apply bulk status changes.
6. When all active findings in your maintained projects have been prioritized, the message **Triage queue is empty** confirms that no further items require immediate triage.

## My queue {#my-queue}

Monitor vulnerabilities across projects assigned to you or your teams:

1. Open **Work › My queue** from the navigation sidebar, or select the **My queue** tab from the findings workbench.
2. Verify assigned project boundaries. The queue displays findings from projects where you have role-based access control assignments, including direct memberships, operational team memberships, and parent product portfolio grants.
3. Combine project assignment with filters. Unlike manual project selection, **My queue** maintains your personal project scope while allowing you to filter by tool, severity, age, or linked issue status (age and issue are under **More filters**).
4. Address empty queue states. If no findings match your active filters, or if all vulnerabilities in your assigned projects are resolved, **Your queue is empty** appears. If a project you work on is missing from the list, ask the project owner to grant you direct access or add your team to the project.

## What happens next

- Findings triaged or updated in either queue are reflected in metrics and leaderboards on their next refresh (the sidebar count within a minute).
- You can switch between **Triage queue**, **My queue**, and **All findings** without losing your active filter selections.

## See also {#see-also}

- [Findings workbench](workbench.md)
- [Sign in and first look](../start/sign-in-and-first-look.md)
- [Risk acceptance](../governance/risk-acceptance.md)
