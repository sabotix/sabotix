---
title: Issues and tracker sync
type: how-to
audience: [developer, maintainer, owner, admin]
verified: 0.9.9
updated: 2026-11-21
endpoints: [issue_bindings.save, issue_bindings.validate, issue_bindings.delete, issue_bindings.convert, issue_bindings.check_workflow, projects.create_issue, projects.read_finding_issue, reports.issues, integration_webhooks.receive, integration_connections.set_webhook, integration_connections.rotate_webhook_secret, integration_connections.save_webhook_signing_token, integration_connections.set_webhook_scan_trigger, integration_connections.set_polling, integration_connections.poll_connection_now]
settings: [INTEGRATION_WEBHOOKS_ENABLED, MANUAL_SCAN_ENABLED]
enabled_by:
---

# Issues and tracker sync

Bind issue trackers to projects, open tracked tickets from vulnerability findings, monitor synchronised issues, and configure tracker polling and inbound webhooks.

## Before you start {#before-you-start}

- Opening issues from findings: Requires developer access or higher on the project.
- Configuring project issue tracker targets: Requires the `admin` or `sec_admin` role, or owner access on the project.
- Viewing the Issue tracking report: Available to any signed-in user for their granted projects; `admin`, `sec_admin` and `manager` see issues across all projects.
- Triggering **Check now**: Requires `admin` or `sec_admin`, or owner access on the project.
- Triggering **Poll now** and editing webhooks: Requires the `admin` role.
- Prerequisites: Creating an issue needs a bound issue tracker target on the project (see below), which in turn needs at least one integration connection with issue tracking enabled (GitLab, GitHub, Jira, or Azure DevOps) under **Integrations › Connections**. Bitbucket does not open issues; bind a Jira connection for a project whose repositories are on Bitbucket.

## Binding an issue tracker target to a project {#binding-an-issue-tracker-target-to-a-project}

Each project can bind one issue tracker target as the destination for tickets opened from its findings.

### Configuring the target {#configuring-the-target}

1. Open the project page and select **Settings**; the **Project Settings** window opens.
2. Scroll to the **Issue tracker target** section.

    ![The Issue tracker target section of the Project Settings window with a validated target](../img/integrations/binding-section.png#only-light)
    ![The Issue tracker target section of the Project Settings window with a validated target](../img/integrations/binding-section-dark.png#only-dark)
3. Select an active connection under **Connection**.
4. Enter the target in the field the provider names:
    - GitLab: **Project path** (`group/project`).
    - GitHub: **Repository (owner/repo)**.
    - Jira: **Project key** (for example `SEC`).
    - Azure DevOps: **Project** (for example `Payments`).
5. Configure provider-specific fields if applicable:
    - Jira: Choose an **Issue type** (such as Bug or Task; sub-tasks are rejected because they require a parent), select a **Security level** if configured in Jira, and map finding severities to Jira priorities.
    - Azure DevOps: Choose a **Work item type** (such as Bug, Issue, or Task), and optionally specify an **Area path** and **Iteration path**.
    - **Extra labels**: Enter comma-separated labels that will be added to every opened issue or work item.
6. Ensure **Enabled** is ticked.

### Validating and saving {#validating-and-saving}

- **Validate**: Select **Validate** to check the target with the tracker. **Validate** asks the tracker whether the target exists and takes issues, checks the connection's access, and reads what the target offers (Jira: issue types, security levels, priorities, statuses; Azure DevOps: work item types and states).
- **Check workflow**: For Jira targets, select **Check workflow** to test whether transitions into the Done category and initial status categories can be performed without missing required fields.
- **Save target**: Select **Save target** to store the binding. The dashboard stores the configuration and records the validation status.
- **Convert to this binding**: If the project still has a legacy project mapping (the **Project mappings (legacy)** page, `/config`), select **Convert to this binding** to bind the GitLab connection and that path in one step; the mapping row stays.
- **Remove target**: Select **Remove target** to delete the binding. When removed, issues can no longer be opened for findings of the project unless a legacy target applies.

### Where an issue goes {#issue-target-layers}

A project's issue target is the first of four layers that has one. The **Issue tracker target** section of **Project Settings** shows which layer answers, and the **Create issue** window shows it as a chip:

1. **The project's own target** (**Bound target**): the one set above. A project owner chooses among the targets an administrator or `sec_admin` approved (the **Approved targets** card on **Integrations › Connected features**) or the project's repository; an administrator or `sec_admin` may type any target. A target that is no longer on the approved list keeps working and shows **Not on the approved list**. If the project's own target is disabled, no lower layer takes over: the project has no target.
2. **The Product default** (**From Product default**): the **Default issue target for this Product** card on the Product page. It covers the Product's projects that have no target of their own.
3. **The installation default** (**From installation default**): the **Installation default issue target** card on **Integrations › Connected features**. It covers every project with neither of the above.
4. **The repository address** (**From the repository address**, shown in Project Settings as **Automatic from the repository address**): used only while **Derive the issue target from the repository address** (**Automatic issues** on **Connected features**, off at first) is on. It applies to a project whose environments name a repository on a host with a saved GitLab connection that opens issues.

Only an administrator or `sec_admin` writes the Product and installation defaults (**Save default**, **Remove default**). With no layer, Project Settings says **No target**. A default never moves existing issues. A default whose connection is disabled, or has Issues off, leaves the projects that inherit it without a target.

## Creating an issue from a finding {#creating-an-issue-from-a-finding}

### Single issue creation {#single-issue-creation}

1. Open any active finding page.
2. Select **Create issue** in the action bar.

    ![The Create Issue window with the bound issue target, the title and the description](../img/integrations/create-issue.png#only-light)
    ![The Create Issue window with the bound issue target, the title and the description](../img/integrations/create-issue-dark.png#only-dark)
3. Review the **Issue target**:
    - If a target applies to the project, the form displays the connection name and target with a chip that says where it came from: **Bound target**, **From Product default**, **From installation default** or **From the repository address** (see [Where an issue goes](#issue-target-layers)). The target cannot be changed in the form.
    - If none applies, the form offers legacy targets if configured, or displays an alert indicating that a target must be bound first (or that the project's target is disabled).
4. Review the prefilled fields:
    - **Title**: Defaults to `[Vuln] <finding title>`.
    - **Description**: Prefilled with a vulnerability report with the title, severity, status, date found, description, mitigation and a link back to the finding (**View in Dashboard**).
5. Select **Create Issue**.

The dashboard renders the ticket body according to the provider format (Markdown for GitLab and GitHub, Atlassian Document Format for Jira Cloud, Jira Wiki markup for Jira Data Center, and sanitized HTML for Azure Boards) and appends a tracking marker (`secops-finding:<id>`). Once created, the ticket link appears on the finding page.

### Bulk issue creation {#bulk-issue-creation}

To open tickets for multiple findings at once:

1. Open the project page where all findings belong to the same project.
2. Select the desired active findings using the checkboxes in the table.
3. In the bulk action bar, select **Create issue**. The **Bulk Create Issues** window opens and shows the bound target (**GitLab Project Path / ID**, read-only) and the number of findings; confirm with **Create Issues**.
4. The dashboard performs a synchronous pre-check:
    - Findings that already have a linked issue are skipped.
    - Closed findings are skipped.
    - Findings whose project target is disabled or unbound are skipped.
    - Findings in a group issue (see [Open issues by rule](issue-rules.md)) are skipped: the group's issue tracks them.
5. Eligible creations are staged in the background delivery queue. A background delivery job processes the queue at the tracker rate limit, creates the issues, and links them to the findings.

If a tracker rejects a ticket delivery permanently or exceeds retry attempts, the request moves to a dead-letter state with the failure reason recorded.

### Issues opened by rules {#issues-opened-by-rules}

An administrator can also let rules open issues in the project's issue tracker target: one per matching finding, or one per component and version. They are delivered and kept in sync like the ones you open by hand. See [Open issues by rule](issue-rules.md).

## The Issue tracking report {#issue-tracking-report}

Monitor tracked tickets across your projects from the central report:

![The Issue tracking report with the summary cards and the list of tracked issues](../img/integrations/issues-report.png#only-light)
![The Issue tracking report with the summary cards and the list of tracked issues](../img/integrations/issues-report-dark.png#only-dark)

1. Open **Analytics › Issue tracking** from the sidebar.
2. Scoping:
    - Administrators, security administrators (`sec_admin`) and managers (read-only) see all tracked issues across the installation.
    - Other users see only tracked issues for projects where they hold explicit membership access.

### KPI summary cards {#kpi-summary-cards}

- **Total Linked**: Total count of active issues currently linked to dashboard findings.
- **Open Issues**: Linked issues currently in an open state in the external tracker.
- **Closed Issues**: Linked issues currently resolved or closed in the external tracker.
- **Differ from tracker**: Issues whose tracker state differs from the finding state in the dashboard (for example, closed by hand in the tracker while the finding remains active).

### Filtering tracked issues {#filtering-tracked-issues}

Use the filter bar to narrow down the table:

- **Project**: Filter by specific project.
- **Product**: Filter by Product. Shown in front of **Project** when you reach more than one Product.
- **Status**: Filter by dashboard issue status (**Opened** or **Closed**).
- **Tracker**: Filter by synchronization state:
    - **Agrees with the finding**: The tracker state and finding state are consistent.
    - **Differs from the finding**: The issue was closed or reopened by hand in the tracker, diverging from the finding.
    - **Not answering**: The tracker has not responded or the connection is paused.
    - **Gone**: The issue was deleted or moved in the tracker.

## Tracker synchronization and polling {#tracker-synchronization-and-polling}

### Core rule: findings never change from tracker polling {#core-rule-findings-never-change-from-tracker-polling}

The status recorded on the link reflects the remote ticket (`tracker_state`). **A finding is never automatically closed or reopened by tracker polling.** A finding closes only through a new scan, a person's status change, or an automatic rule. If an issue is closed in the tracker while the finding remains open, the dashboard displays a warning banner and a difference indicator chip, prompting reviewers to verify the fix or rescan.

### Polling schedule and lanes {#polling-schedule-and-lanes}

The background job `tracker_poll` runs every 10 minutes for every connection that has issue tracking and polling enabled.

- What is polled: All active linked issues, plus issues closed within the past 30 days. Issues closed more than 30 days ago are retired from active polling.
- Change lane: Uses batch endpoints to retrieve changes efficiently (GitLab up to 100 per request, Jira Cloud bulkfetch up to 100, Azure Boards up to 200, GitHub update cursor).
- Verification lane: Performs single issue lookups (up to 5 per connection per poll) prioritizing unread and least-recently-read links to detect deleted or unreachable issues.
- Budgets: Each connection operates under an hourly request budget (GitLab: 600, GitHub: 300, Jira: 300, Azure DevOps: 120). If the budget is exhausted, polling skips until the next hour window.
- Pauses:
    - `401 Unauthorized`: The connection pauses polling until the end of the hour or until a valid credential is saved.
    - `429 Too Many Requests`: The connection pauses for the provider `Retry-After` duration (up to 2 hours).

### Manual refresh buttons {#manual-refresh-buttons}

- **Poll now**: Located on the connection page under the **Polling** card. Limited to administrators, maximum once per minute per connection. Triggers an immediate poll of the connection within its hourly budget.
- **Check now**: Located on the discrepancy banner on the finding page. Available to administrators, security administrators, and project owners, maximum once per minute per link. Performs a single read of the specific issue.

### Orphaned links {#orphaned-links}

When a single read answers `404 Not Found` (GitHub also `410`), the link becomes orphaned: the dashboard writes nothing more to it, keeps reading it, and lets you open a new issue for the finding. If the issue answers again, the link is restored.

## Inbound provider webhooks {#inbound-provider-webhooks}

Inbound webhooks provide near-real-time updates when issues change in the external tracker. Webhooks are optional; polling alone is the default baseline.

### Requirements {#requirements}

Webhooks require two switches to be enabled:

1. **Accept provider webhooks** (`INTEGRATION_WEBHOOKS_ENABLED`): Global switch located under **Integrations › Connected features › Inbound webhooks** (default off).
2. The **Accept webhooks from** switch in the **Webhooks** card of the individual connection page. The connection's host name follows the label; on an Azure DevOps connection "(basic authentication)" ends it.

### Security and payload handling {#security-and-payload-handling}

- Secret verification: In the **Webhooks** card an administrator selects **Generate secret**; the secret is shown once ("Copy it now: it is not shown again"), and **Rotate secret** replaces it. Inbound requests must include valid authentication:
    - GitLab: `X-Gitlab-Token` header, or the optional GitLab signing token verified via `webhook-signature` within a 5-minute clock skew window. A delivery with `webhook-signature` is judged by the signature alone and is refused without a saved signing token.
    - GitHub: HMAC-SHA256 signature in `X-Hub-Signature-256`.
    - Jira Cloud and Bitbucket: HMAC-SHA256 signature in `X-Hub-Signature`.
    - Azure DevOps: HTTP basic authentication (user name `webhook`, the secret as the password); the dashboard's address must be HTTPS.
    - Jira Data Center: Unsigned webhooks are not accepted; Data Center connections use polling only.
- Untrusted payload rule: A delivery is only a hint: the dashboard never applies state from the request body. A valid delivery queues a background read (`webhook_dispatch`) of the issue's state from the tracker API.

## Scan triggers from push and tag events {#scan-triggers-from-push-and-tag-events}

With webhooks enabled, push and tag events can trigger scans of matching environments:

- Requirements: Requires `INTEGRATION_WEBHOOKS_ENABLED`, the connection **Webhooks** switch, the connection switch **Start a scan on push and tag events**, and the global manual scan engine (`MANUAL_SCAN_ENABLED`).
- Target matching: The incoming branch or tag is matched against active Environments whose repository address is that repository on this connection and whose newest import was on the pushed branch (for a tag push: on a tag).
- Rate limiting: A connection initiates at most 20 scans per hour.
- Gate checks: Busy environments (currently running a scan) and commits scanned within the last 10 minutes are skipped.

## Troubleshooting {#troubleshooting}

| Symptom | Probable cause | Resolution |
|---|---|---|
| Webhook answers `404` | Global switch `INTEGRATION_WEBHOOKS_ENABLED` is off, connection webhook switch is off, or secret is missing. | Verify both switches are enabled and confirm the webhook secret on the connection page. |
| Webhook answers `401` | Mismatched secret, missing signature header, or expired GitLab signing token. | Rotate or re-enter the secret in the provider webhook settings. For Azure DevOps, verify the basic authentication credentials. |
| Polling card reports "Last poll skipped" | The connection exceeded its hourly request budget. | Wait for the next hourly window; polling resumes automatically. |
| Closed issue is no longer updated | The issue closed more than 30 days ago. | Issues closed past 30 days are excluded from regular polling. Use **Check now** on the finding page for an on-demand update. |
| Push event does not trigger a scan | Scan trigger switch is off, hourly limit of 20 scans reached, environment is busy, or commit was scanned recently. | Read the reason (`busy`, `same commit`, `hourly limit`) in the delivery log on the connection page. |

## See also {#see-also}

- [Open issues by rule](issue-rules.md)
- [Integrations overview](overview.md)
- [Scan reports](../notifications/scan-reports.md)
