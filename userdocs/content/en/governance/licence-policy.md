---
title: Open-source licence policy
type: how-to
audience: [everyone]
verified: 0.9.13
updated: 2026-12-22
endpoints: []
settings: []
enabled_by:
---

# Open-source licence policy

The installation keeps one list of open-source licences, with a verdict for each: **Allow**, **Review** or **Deny**. Administrators and security administrators fill in the list. The dashboard then shows the verdict next to every licence that the scans find, on a project's **Licences** page, on the list of packages under denied or review licences, and on each licence finding.

The verdict is a label only. No finding changes its status, severity or SLA because of it.

## Before you start {#before-you-start}

- Only an administrator or a security administrator can add, change or delete a row of the policy. Other people do not see the policy page, but they see the verdicts on the pages described below.
- Licence findings come from Trivy scans that check licences. In CI, add `license` to Trivy's `--scanners` option; a scan started in the dashboard does not check licences. A scan without that check opens no licence finding, so no licence appears on these pages.
- Until the policy has a row, no page shows a verdict. The pages say that no policy is defined.

## Define the policy {#define-the-policy}

1. Select **Governance › Open-source licences** in the sidebar.
2. Under **Add a licence**, enter the **Licence id**, for example `GPL-3.0-only`. Choose a **Verdict** and, if you want, write a **Reason (optional)**. Select **Add licence**.
3. The table below lists the rows with the **Licence id**, **Verdict**, **Reason**, **Last changed** and **Actions** columns.
4. To change a row, choose another **Verdict** or edit the **Reason**, then select **Save**. To remove a row, select **Delete**.

Every change is recorded in the audit log.

### How a licence is matched {#matching}

- A licence is matched by its whole name, in any letter case. `GPL-3.0` and `GPL-3.0-only` are two different rows. Write the name the scanner reports.
- A licence can have one row only, whatever its letter case.
- A licence with no row is shown as **Policy: not listed**. It is never shown as allowed.

The verdicts show on the pages as follows.

| Verdict | Shown as |
|---|---|
| Allow | Policy: Allow |
| Review | Policy: Review |
| Deny | Policy: Deny |
| No row | Policy: not listed |

## Where the verdicts show {#where-verdicts-show}

### The Licences page of a project {#project-licences}

1. Open a project and select **Licences** in the header, next to **Components**.
2. The page lists the open licence findings of the project, one row for each package, version and licence. The columns are **Package**, **Version**, **Licence**, **Scanner category**, **Policy** and **Last seen**.
3. The rows are ordered Deny first, then Review, then not listed, then Allow. To look at one environment, choose it in the list and select **Apply**. Select **Clear** to show all environments again.
4. When the page has no list to show, it says why:
    - **No licence policy is defined, so no verdict is shown.** Administrators and security administrators see a link to **Define the licence policy** here.
    - "No open licence finding for this scope." Licences come only from Trivy scans that check licences. The page cannot tell a project that was never checked for licences from a project whose packages raised no licence finding.
    - "This project has more than the page limit of licence findings, so the list is not shown." Choose one environment to narrow the list.

### Packages under denied or review licences {#denied-and-review-packages}

This list covers the whole installation. Open it with **Deny and review, all projects** on a project's **Licences** page, or with **Packages under denied or review licences** on the policy page.

1. The columns are **Project**, **Environment**, **Package**, **Version**, **Licence**, **Policy** and **Last seen**.
2. Choose a verdict in the **Verdict** list: **Deny and review** shows both and is the default, or choose **Deny** or **Review** alone. Select **Apply**. Select **Clear** to show the default again.
3. You see only the projects you hold a grant on. Administrators, security administrators and managers see every project.
4. **Export CSV** downloads every row for the chosen verdict and the same scope, not only the page you see. Each export is recorded in the audit log. When the list is longer than the page limit, the page does not show it. Choose one verdict and try again.

### On a licence finding {#on-a-finding}

On a licence finding, the **Policy** badge sits next to the licence category badge in the right-hand column of the finding page. It reads Policy: Deny, Policy: Review, Policy: Allow or Policy: not listed. Hover over the badge to read the reason written for the row. The badge also appears next to the finding in the findings lists. It does not appear when no policy is defined.

## What the policy does not change {#what-it-does-not-change}

- No finding changes its status, severity, risk level, priority or SLA, and no finding is opened or closed.
- A changed row changes what the pages show from the next time they open. No finding is rewritten.
- A change of licence in a package shows as a new licence finding. The policy then judges that finding.

## See also {#see-also}

- [Components](../projects/components.md)
- [Product and project pages](../projects/product-and-project-pages.md)
- [Finding page](../findings/finding-page.md)
