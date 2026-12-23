---
title: False positives
type: how-to
audience: [everyone]
verified: 0.9.13
updated: 2026-12-22
endpoints: [projects.false_positives_list, projects.delete_false_positive, projects.remove_finding_from_fp, projects.mark_finding_false_positive]
settings: [ADV_CONTENT_CHECK_ENABLED, ADV_CONTENT_AUTO_DISMISS_ENABLED, OS_KERNEL_HEADER_AUTO_FP_ENABLED, ADV_CROSS_ECOSYSTEM_AUTO_FP_ENABLED, CPE_EXTRAS_AUTO_FP_ENABLED, AI_FP_AUTO_APPLY_ENABLED]
enabled_by:
---

# False positives

A false positive decision is kept as a bundle: one justification and one optional review date for one or more findings. This page lists the bundles, shows what is in them and lets you withdraw them. It also lists the ways a finding can become a false positive without a person.

## Before you start {#before-you-start}

- Everyone who is signed in can open the list. `admin`, `sec_admin` and `manager` see every bundle. Others see the bundles that have a finding on a Project they were granted access to, and only those findings.
- To mark a finding as a false positive, you need developer access or higher on its Project, or the `admin` or `sec_admin` role.
- To withdraw a bundle or remove a finding from it, you need maintainer access or higher on every Project the bundle covers, or the `admin` or `sec_admin` role.

## How a bundle is made {#how-a-bundle-is-made}

On the finding page, select **Mark false positive**. In the window, enter **Justification / Reasoning** (required), and optionally a **Bundle Name (Optional)** and a **Review Date (Optional)**. A review date also opens a case **False positive re-review due** in the [Review queue](../findings/review-queue.md), due on that date. **Mark FP** on several selected findings makes one bundle per finding.

## View the bundles {#view-bundles}

1. Select **False positives** under **Governance** in the sidebar.

    ![The False positives list with the bundles](../img/governance/fp-list.png#only-light)
    ![The False positives list with the bundles](../img/governance/fp-list-dark.png#only-dark)
2. To narrow the list, choose a Product or a Project and select **Apply**.
3. The table has one row per bundle, newest first:
    - **Bundle Name**.
    - **Review Date**, or **No review set**.
    - **Linked Findings**: the number of findings, or how many of them you can see. Select it to open the details.
    - **Justification**: the reason given when the bundle was made.
    - **Status**: **Active** or **Withdrawn**. Hover over **Withdrawn** to see the date and the reason.
    - **Actions**: **Details**, and **Withdraw** while the bundle is active and you can see all its findings.

## Inspect a bundle {#bundle-details}

1. Select **Details**, or the number of linked findings, on a row.
2. The window shows the **Owner**, **Created By**, **Review Date** and **Status**, the full **Justification**, and, for a withdrawn bundle, who withdrew it, when, and why. **Linked Findings** lists each finding with its severity.
3. Select **Close** when you are done.

## Remove a finding from a bundle {#remove-finding}

If one finding should no longer be a false positive and the others should stay:

1. Open the bundle with **Details**.
2. In **Linked Findings**, select **Remove** next to the finding and confirm.

The finding reopens unless another decision still covers it.

## Withdraw a bundle {#withdraw-bundle}

When the whole decision is no longer valid:

1. Select **Withdraw** on the bundle's row.
2. Enter the **Reason for Withdrawal**. It is required.
3. Select **Withdraw Bundle**.

Each linked finding is evaluated again on its own and reopens unless another decision, such as a risk acceptance or a second bundle, still covers it. The bundle stays in the list as **Withdrawn**, with its justification and your reason.

## False positives that need no person {#automated-sources}

Six sources can make a finding a false positive without a person:

- Scanner suppressions: a result that the scanner itself marked as suppressed (SARIF suppressions, Gosec, Semgrep JSON and Checkov) is imported as a false positive. When a later import reports it without the suppression, it is reopened. A decision made by a person is never touched.
- Package content check: with `ADV_CONTENT_CHECK_ENABLED` and `ADV_CONTENT_AUTO_DISMISS_ENABLED` both on, a finding is marked as a false positive when its artifact carries none of the advisory package's code. A finding on the KEV list or an urgent one is never marked. If the content result changes later, the finding is reopened. Both settings are off by default and are on the Advisory tab of the settings.
- Kernel headers: with `OS_KERNEL_HEADER_AUTO_FP_ENABLED` on (off by default), kernel CVEs that Trivy reports on `linux-libc-dev` in a container image are marked as false positives, when the same scan has no kernel package. It never applies to a KEV or urgent finding or against a person's decision.
- Other ecosystems' advisories: with `ADV_CROSS_ECOSYSTEM_AUTO_FP_ENABLED` on (off by default), a Dependency-Check finding is marked as a false positive when the advisories of its CVE name only packages of other ecosystems. It never applies to a KEV, urgent or Critical finding or against a person's decision. See [Mismatch candidates](../threat-intel/advisory-and-cpe-checks.md#cross-ecosystem-candidates).
- pip extras names: with `CPE_EXTRAS_AUTO_FP_ENABLED` on (off by default), a Dependency-Check finding that rests only on a CPE built from a pip extras name is marked as a false positive. It works only while the CPE check is on, and never applies to a KEV, urgent, unscored or Critical finding or against a person's decision.
- AI review: only with `AI_FP_AUTO_APPLY_ENABLED` on (off by default), and only when the checks in [AI review](../findings/ai-review.md) pass. Otherwise the AI only suggests a false positive and a person applies it.

## When a finding comes back {#reopening}

A false positive finding becomes active again when:

- a bundle is withdrawn, or the finding is removed from it, as described above;
- someone selects **Revert False Positive** on the finding page;
- an automatic source above reopens it;
- an AI review of a person's false positive decision flags it and reverses it. This does not happen to a decision made by an `admin` or a `sec_admin`. See [AI review](../findings/ai-review.md).

## See also {#see-also}

- [Findings workbench](../findings/workbench.md)
- [Changing status and bulk actions](../findings/changing-a-status.md)
- [Risk acceptance](risk-acceptance.md)
- [AI review](../findings/ai-review.md)
