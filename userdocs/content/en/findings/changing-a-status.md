---
title: Changing status and bulk actions
type: how-to
audience: [developer, maintainer, owner, admin, sec_admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - projects.toggle_finding_status
  - projects.bulk_action
  - projects.delete_manual_finding
  - dashboard.all_findings
settings: []
enabled_by:
---

# Changing status and bulk actions

Update finding triage statuses, dismiss false positives, request risk acceptances, and perform bulk operations across active findings.

## Before you start {#before-you-start}

- You need developer access or higher on the finding's Project, or the `admin` or `sec_admin` role. A bulk action needs that on every selected Project.
- Marking findings as false positives or submitting risk acceptances requires providing an explanatory justification note.
- Deleting manual findings requires `maintainer` or `owner` access. Scanned findings cannot be deleted; they must be mitigated or dismissed as false positives.
- Users with the `admin` or `sec_admin` role keep their false positive and risk acceptance decisions even when the AI disagrees.

## Changing status on an individual finding {#single-finding-status}

Manage finding resolutions directly from the sidebar rail on the finding page:

![The right side of the finding page with the AI Assessment, Automatic issues and Change Status cards](../img/findings/status-menu.png#only-light)
![The right side of the finding page with the AI Assessment, Automatic issues and Change Status cards](../img/findings/status-menu-dark.png#only-dark)

1. Open the finding from the findings workbench or project page.
2. Locate the **Change Status** card in the right-hand column:
    - **Mark false positive**: Select **Mark false positive**. In the **Mark False Positive** window enter **Justification / Reasoning**; a **Review Date** sets a reminder to look at it again. The finding leaves the open counts. **Revert False Positive** makes it active again.
    - **Request risk acceptance**: Select **Request risk acceptance**. This action does not close the finding immediately; instead, it submits a pending risk acceptance request. The finding is marked as risk accepted only after an authorized maintainer or security administrator approves the request. A closed finding cannot be requested for risk acceptance. To withdraw an active acceptance, select **Revert Risk Acceptance**. The form and the approval steps are described in [Risk acceptance](../governance/risk-acceptance.md).
    - **Fixing a finding**: There is no **Mark fixed** button. Push the fix and run the scan on the same Environment; when the scanner no longer reports the finding, the dashboard closes it as fixed (see **How to Resolve This Vulnerability** on the page).

## Deleting manual findings {#delete-finding}

Only findings created by hand can be deleted (maintainer or owner):

1. Open the manual finding and select **Edit**.
2. Select **Delete** and confirm.

The deletion is written to the audit log. Findings reported by a scanner cannot be deleted.

## Performing bulk actions {#bulk-actions}

Execute triage and remediation actions across multiple findings simultaneously:

1. Open **Work › Findings** to use the workbench, or open the findings tab on a Project page.
2. Select the checkboxes beside the target findings in the results table. The floating bulk action bar appears at the bottom of the screen showing the number of selected items.

    ![The bulk action bar with two findings selected and the Mark FP and Request RA buttons](../img/findings/bulk-bar.png#only-light)
    ![The bulk action bar with two findings selected and the Mark FP and Request RA buttons](../img/findings/bulk-bar-dark.png#only-dark)
3. Tick every row on the page; when the filter matches more than one page, the bar offers **Select all N matching**. The action then applies to every finding the current filter matches, up to 500; a larger set is refused and you narrow the filter.
4. Choose an action button:
    - **Create issue** (Project page only): opens one issue per selected open finding in the Project's bound issue tracker; the dashboard queues them and creates them within minutes. Findings that already have an issue, or are closed, are skipped.
    - **Mark FP**: Marks all selected findings as False Positive in one operation. Enter the required **Reason / Note** in the confirmation window.
    - **Request RA**: Submits one risk acceptance request covering all selected findings. The request is pending approval; the findings stay active until it is approved.
5. To cancel or uncheck selections, select the clear icon in the floating bar.

## What happens next {#what-happens-next}

- A flash message at the top of the page reports the result, for example that the finding was marked as a false positive, or **Risk acceptance requested — pending approval.**; after a bulk action it counts the findings changed and skipped.
- A risk acceptance request waits for an eligible approver. Nobody approves their own request.
- Each decision is written to the audit log (**Administration › Audit log**), and the linked issue, if there is one, is updated.
- A false positive can be reverted with **Revert False Positive**; an approved risk acceptance with **Revert Risk Acceptance**.

## Understanding automated closure and reopening {#automated-closure}

The scanner import manages finding lifecycles:

- **Automated closure**: When a new scan is uploaded for the same Environment, scanner, test title and service (`close_old_findings=true`) and the run is complete, open findings in that stream that the scanner no longer reports close as mitigated.
- Scans started in the dashboard: a scan of a whole repository closes findings the same way, unless it failed, was cancelled or was incomplete. With Semgrep it closes a finding only when the run had that finding's rule.
- Reactivation: If a later scan on the same stream reports a previously closed finding again, the dashboard reopens it.
- **Protected decisions**: Findings closed as False Positive or through approved Risk Acceptance are protected; subsequent scanner reimports will not reactivate them.
- Awaiting fix: a finding the dashboard accepted by awaiting-fix acceptance reopens when a fix the advisory names is published, and not when a newer release alone appears; see [Automatic risk rules and awaiting-fix acceptance](../governance/automatic-risk-rules.md#no-fix).

## See also {#see-also}

- [Findings workbench](workbench.md)
- [Risk acceptance](../governance/risk-acceptance.md)
