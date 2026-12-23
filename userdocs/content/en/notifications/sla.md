---
title: SLA policies and breaches
type: concept
audience: [maintainer, owner, sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [config.sla_index]
settings: []
enabled_by:
---

# SLA policies and breaches

An SLA policy gives each severity a number of days. A finding that is still open when its days run out is a breach.

## How the deadline is set {#how-it-works}

- The deadline is the finding's date plus the days of the policy for its severity. If the finding's SLA clock was restarted (for example when a risk acceptance ended), the restart date is used instead of the finding's date.
- A finding's risk level can shorten the deadline. **Risk-Based SLA** rules give a number of days per prioritization engine and risk level; the shorter of the severity days and the risk-level days applies. A risk rule never gives a deadline to a severity that has no policy.
- Only open findings are counted. A finding that is mitigated, a false positive, a duplicate, out of scope or risk accepted is not a breach.
- A finding is a breach when its deadline is before today (UTC date) and a policy is enabled for its severity.

## Which policy applies {#policy-hierarchy}

The dashboard takes the first policy it finds for the finding's project and severity:

1. The project's own override, set on the **Overrides** table of the SLA page, or under **SLA Configurations (Days)** in the project's settings window. A value equal to the inherited one is not stored, so the project keeps following the level above.
2. The override of the project's product (the portfolio the project belongs to), set on the same table.
3. The instance default, under **Global Defaults** on the SLA page.

A severity with no policy at any level has no deadline, so its findings are never breaches. Clearing a field removes that level's value for the severity.

## Where to change policies {#policies-page}

Open **Governance › SLA overrides**. The `admin` and `sec_admin` roles can use it.

![The SLA policies page](../img/notifications/sla-page.png#only-light)
![The SLA policies page](../img/notifications/sla-page-dark.png#only-dark)

- **Global Defaults**: days for each severity, then **Save Global Defaults**.
- **Overrides**: **Add Override** opens a window where you pick the **Level** (**Product** or **Project**), the **Target**, the **Severity** and the **Days to Remediate**. The table edits existing overrides, saved with **Save Overrides**.
- **Risk-Based SLA**: **Add Rule** takes a **Prioritization Engine**, a **Risk Level** and **Max Days to Remediate**.

## Where breaches show {#breaches-and-indicators}

- Findings workbench: the **SLA breached** chip filters the list to breaches, and the table has an **SLA Status** column.
- Finding page: a box shows **SLA window** with the expiry date and the days left, or **Past SLA** with the days overdue.
- Project page: a **Past SLA** count and an **SLA compliance** chart (the share of active findings inside their SLA window).
- **Activity Center**: the **Breaches** tab. See [Notifications and activity tracking](notifications.md#activity-center).
- Daily SLA digest: every day at 09:00 Turkey time (UTC+3), one e-mail per project that has breached findings, to the project's contacts. If chat is enabled for the project, a chat message goes to its webhooks as well. Projects marked out of development get none.
- Weekly reports: the developer report lists findings that have breached or will breach within 7 days; the manager report counts breaches. See [Weekly reports](weekly-reports.md).

## See also

- [Notifications and activity tracking](notifications.md)
- [Weekly reports](weekly-reports.md)
