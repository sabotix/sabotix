---
title: Risk acceptance
type: how-to
audience: [everyone]
verified: 0.9.13
updated: 2026-12-22
endpoints: [projects.risk_acceptances_list, projects.new_risk_acceptance, config.config_product_risk_approval]
settings: []
enabled_by:
---

# Risk acceptance

Request, review, and track risk acceptance decisions that temporarily remove active findings from open risk counts.

## Before you start

- You need a signed-in user account. On **Governance › Risk acceptances**, `admin`, `sec_admin` and `manager` see every acceptance; others see those with a finding on a Project they were granted access to, and only those findings. You can narrow the list by Product and Project and select **Apply**.
- To request a risk acceptance, you need at least developer access to the projects containing the target findings.
- To approve or reject a risk acceptance, you must be an eligible approver. Dual control is strictly enforced: nobody can approve their own request, including `admin` and `sec_admin` users.

## Requesting risk acceptance {#request}

You can request risk acceptance from a finding page or by creating a new bundle manually.

=== "From a finding page"

    1. Open the finding details page.
    2. Select **Request risk acceptance**.
    3. In the modal, enter the required **Justification / Proof**.
    4. Optionally provide **Security Mitigations / Compensating Controls**.
    5. Set the **Expiration Date**, or check **Permanent — accept indefinitely**.
    6. Review **Auto-reactivate finding on expiry** and **Restart SLA clock on expiry**.
    7. Select **Submit Request**.

    ![The Request Risk Acceptance window on a finding page](../img/governance/ra-request-modal.png#only-light)
    ![The Request Risk Acceptance window on a finding page](../img/governance/ra-request-modal-dark.png#only-dark)

=== "From the risk acceptances page"

    1. Open **Governance › Risk acceptances**.
    2. Select **Request New RA**.
    3. Under **New Bundle Details**, enter **Bundle Name**, select **Bundle Owner**, and provide **Justification / Proof**.
    4. Optionally provide **Security Recommendations**.
    5. Set **Expiration Date** or select **Permanent — accept indefinitely**.
    6. Under **Attach Initial Findings**, provide comma-separated finding identifiers.
    7. Select **Submit Request**.

## Reviewing requests {#reviewing-requests}

Submitted requests remain in a pending state and do not take effect until an authorized user reviews and approves them. Findings stay active until approved.

1. Open **Governance › Risk acceptances**.
2. Select the **Pending Approval** tab to review pending requests. The **Activity Center** also highlights pending approvals under its **Approvals** tab.
3. In the list, locate the group and select **Details** (or **Review decision**).

    ![The Risk acceptances list with the pending request](../img/governance/ra-list.png#only-light)
    ![The Risk acceptances list with the pending request](../img/governance/ra-list-dark.png#only-dark)
4. Review the request details, justification, and linked findings:
    - If advisory evaluation is active, the **AI pre-check · advisory only** section displays technical assessment notes. The pre-check is advisory only; human approval remains authoritative.
5. Decide on the request:
    - To accept the risk, select **Approve** and confirm. The findings are immediately marked as risk-accepted and removed from active counts.
    - To decline the request, select **Reject**, enter the **Reason for Rejection**, and select **Reject Request**. The findings remain active.

Eligibility rules determine who can approve or reject a request:

- **Dual control (separation of duties):** The person who requested a risk acceptance cannot approve that same request. Self-approval is unconditionally blocked for all users, including `admin` and `sec_admin`.
- **Global administrators:** Users with the `admin` or `sec_admin` role can approve or reject any request opened by other users, across all Projects.
- **Project maintainers:** Users without global admin roles can approve requests on Projects where they hold at least the minimum approval level configured for that Project (default is maintainer).
- **Cross-Project scope:** If a request spans findings of several Projects, the approver must have sufficient approval authority on all of them.

## Managing expiration {#managing-expiration}

A risk acceptance remains active until its expiration date passes or it is manually expired by a maintainer.

- **Scheduled expiration:** The dashboard runs a daily expiration sweep. When an acceptance's **Expiration Date** passes, its status transitions to **Expired**.
- **Manual expiration:** Maintainers and administrators can expire an approved acceptance at any time by selecting **Expire** on the **Governance › Risk acceptances** list.
- **Reactivation behavior:**
    - When an acceptance expires, each linked finding is re-evaluated. If the finding is not covered by another active risk acceptance or mitigation, its risk-accepted status is cleared.
    - If **Auto-reactivate findings on expiry** was enabled when creating the request, the finding becomes active again and reappears on the workbench.
    - If **Restart SLA clock on expiry** was enabled, the SLA clock restarts from the day the finding is reopened.

## Changing or deleting an acceptance {#changing}

These buttons are hidden if you cannot see all the findings of the acceptance.

- **Edit** (developer access) changes a pending request directly. On an approved acceptance, **Submit Revision for Approval** creates a revision; the approved terms stay in force until an approver decides it.
- **Remove Finding** on the edit page (maintainer access) takes one finding out.
- The trash button on the list (maintainer access) deletes the acceptance: the linked findings reopen unless something else still covers them.

## Project approval rules {#approval-rules}

Each Project can configure the minimum project access level required to approve risk acceptance requests for its findings.

1. Open **Inventory › Project management** (`/config/products`).
2. On the Project's row, open its **Risk Acceptance Approval** settings (`/config/products/<id>/risk-approval`).
3. Set the **Minimum Approver Level**:
    - **Maintainer or above (default)**: Any project member with the maintainer or owner access level can approve requests.
    - **Owner only**: Only project members with the owner access level can approve requests.
    - **Security Admin only**: Regular project maintainers and owners cannot approve requests; approvals require a user with the `sec_admin` (or `admin`) role.
4. Select **Save Changes**.

A maintainer or owner of the Project, an `admin` or a `sec_admin` can change this setting.

Regardless of this setting, users with the `admin` or `sec_admin` role can always approve requests from other users as an operational safeguard. The separation-of-duties rule remains absolute: requesters can never approve their own requests under any circumstance.

## What happens next

- When an eligible approver approves a request, the dashboard marks linked findings as risk-accepted and inactive in a single atomic transaction. The findings no longer appear in open backlog metrics or active risk lists.
- Eligible approvers are e-mailed when a request is submitted, and the requester when it is approved or rejected (e-mail is sent only in production mode).
- If a request is rejected, the bundle status updates to **Rejected** with the provided rejection reason, and linked findings remain active.
- To reverse an approved risk acceptance before it reaches its expiration date, open the group from **Governance › Risk acceptances** and select **Expire**.

## See also

- [Welcome](../index.md)
