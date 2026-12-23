---
title: Review queue
type: how-to
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - dashboard.review_queue
  - dashboard.assign_review_case
  - dashboard.resolve_review_case
settings: []
enabled_by:
---

# Review queue

The review queue lists the findings that an automated check could not finish and that need a person: an AI review that could not decide or could not run, a false positive due for re-review, a verification whose evidence changed, and similar cases.

## Before you start {#before-you-start}

- Everyone who is signed in can open **Review queue** in the sidebar. It lists the cases of the projects you have access to. An `admin` or a `sec_admin` sees the cases of every project.
- Anyone who can see a case in the queue can assign it and close it. There is no separate project level for that.

## How review cases work {#how-review-cases-work}

When an automated check cannot settle a finding, it opens a review case instead of skipping the finding. A case has a finding, a reason, a due date and an owner. The page header counts the open cases and how many are overdue. The case types are:

- **AI could not decide**: the AI could not validate a person's false positive or risk acceptance decision with the evidence it had, or auto-triage of a new finding asked for manual review. The decision or finding stays as it is. Due in 14 days.
- **AI review failed**: an AI review job gave up after its retries. Due in 7 days.
- **False positive re-review due**: the **Review Date** of a false positive has arrived. Due on that date.
- **Verification evidence changed**: a verified finding was changed after it was verified, or nothing recorded what it was verified against. Due in 30 days.
- **Reviewed without source**: an AI review ran without the source code it needed: the file could not be retrieved, only the scanner's matched fragment was available, or the finding has neither a source line nor package data. A path that is not a file of the repository (an image layer, a package cache) opens no case. Due in 14 days.
- **Risk acceptance needs revalidation**: an approved risk acceptance ends within 14 days, or has already ended. Due on its expiration date.
- **Awaiting-fix evidence is stale**: an awaiting-fix acceptance could not be re-checked against the advisories and the package registry, and its last confirming check is older than the evidence maximum age. The acceptance stays in force. Due in 7 days.
- **Awaiting-fix check could not decide**: a dependency finding that holds no acceptance has a newer release available, the advisory does not call it a fix, and the check was still undecided at the longest wait. Due in 14 days.
- **Inventory Watch finding not confirmed by the scanner**: Inventory Watch opened a finding from a component list, and repeated runs of a scanner that reads the package's ecosystem listed the package at that version without reporting the CVE. Keep the finding by resolving the case, or close the finding. Due in 14 days.

While a case is open, the finding is marked as under review.

## Filter the queue {#filtering-the-review-queue}

1. Select **Review queue** in the sidebar.

    ![The Review queue with the case type chips and the table of open cases with their owner and due date](../img/findings/review-queue.png#only-light)
    ![The Review queue with the case type chips and the table of open cases with their owner and due date](../img/findings/review-queue-dark.png#only-dark)
2. Use the chips above the table:
   - **All open** shows every open case you can see.
   - A chip for each case type (**AI could not decide**, **AI review failed**, **False positive re-review due**, **Verification evidence changed**, **Reviewed without source**, **Risk acceptance needs revalidation**, **Awaiting-fix evidence is stale**, **Awaiting-fix check could not decide**, **Inventory Watch finding not confirmed by the scanner**) shows that type, with the number of open cases of the type in brackets.
   - **Overdue** shows cases whose due date has passed.
   - **Assigned to me** shows the cases you own.
   - **Closed** shows the cases that were closed as **Resolved**.

The table has the columns **Type**, **Finding**, **Owner**, **Due** and **Action**. Each row shows the reason, and **Detail** opens more text when the case has some. The list shows 50 cases a page.

## Assign a case {#assigning-a-case}

1. Find the case in the table.
2. In the **Owner** column, open the menu (it shows **Unassigned** or the current owner).
3. Select the person. The list holds the people who have access to the case's project.

The assignment is saved as soon as you choose, and it is written to the audit log.

## Resolve or dismiss a case {#resolving-or-dismissing-a-case}

1. In the **Action** column, select **Close**.
2. Write what was done, or why no action is needed. The text is required.
3. Choose **Resolved** or **Dismissed**.
4. Select **Save**.

The case is closed and the closure is written to the audit log in the same transaction. The finding stops being marked as under review when it has no other open case.

## See also {#see-also}

- [Triage and My queue](triage-and-my-queue.md)
- [Finding page](finding-page.md)
- [Findings workbench](workbench.md)
- [Risk acceptance](../governance/risk-acceptance.md)
- [AI review](ai-review.md)
