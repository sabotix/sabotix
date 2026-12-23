---
title: Relocated risk
type: concept
audience: [everyone]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - relocated_risk.index
  - relocated_risk.withdraw
settings:
  - ADV_DERIVED_FINDINGS_ENABLED
enabled_by: ADV_DERIVED_FINDINGS_ENABLED
---

# Relocated risk

Relocated risk is a CVE that a scanner reported on the wrong package while the package the security advisory names is in the same scan. The dashboard lists these cases and, when an administrator turns the switch on, tracks them on the package the advisory names.

## How it works {#how-it-works}

A scanner sometimes reports a CVE on a helper or sibling package, not on the package the advisory names. If the advisory's package is in the same scan at a version that is affected, or not shown to be patched, and no finding carries the CVE on it, the findings on the wrong package are the only record of that risk. Closing them would leave the risk untracked.

When **Open derived findings on the package the advisory names** is on, the nightly run and every import open a finding on the package the advisory names, for the rows marked **Would be opened**. That finding is a *derived finding*. It is off by default. An `admin` turns it on under **Settings › Advisory**, in the section **Package matching and content check**, and a confirmation window asks first. Derived findings are opened for PyPI, Maven and npm packages only. The confirmation window counts both kinds described here.

A second case: the advisory content check can mark a finding false positive because the scanned jar does not carry the vulnerable code (see [Advisory and CPE checks](../threat-intel/advisory-and-cpe-checks.md#package-content-check)). When the package the advisory names is in no scan of the project, the CVE would then leave the project with no sign of it. With the same switch on, the nightly run opens one derived finding for each project, package, version and CVE, on the package the advisory names, at the closed finding's version. This applies to Maven packages in the same group as the closed finding, and only while the advisory data is not older than 7 days. At most 100 are opened a night; the rest follow on the next nights.

When the package is in another group than the closed finding, no version is known and no finding is opened. The finding's card says "This package is in no scan of the project, and its version is unknown." and the page lists the package under **Package in no scan, version unknown**. A package that shows up in a scan later takes it off the list.

## The relocated risk page {#the-relocated-risk-page}

Any signed-in user can open `/advisory/relocated-risk`. It lists only the Projects you can see: `admin`, `sec_admin` and `manager` see all of them, everyone else sees the Projects they have been given access to. `admin` and `sec_admin` also reach it from the **Relocated risk** link on the advisory content check panel, which the findings lists show under the **Advisory mismatch** preset.

![The Relocated risk page with the summary strip, the project filter and a table of two rows](../img/governance/relocated-risk.png#only-light)
![The Relocated risk page with the summary strip, the project filter and a table of two rows](../img/governance/relocated-risk-dark.png#only-dark)

The strip at the top counts:

- **Package versions**: the rows below, one per scan, package version and CVE.
- **Findings on the wrong package**: the findings those rows point at.
- **Derived finding would be opened**: rows where the next nightly run or import would open one.
- **Derived finding exists**: rows that already have a derived finding, withdrawn ones included.
- **Not derived**: rows where none is opened. The row says why, for example that the version cannot be compared, the advisory data is older than 7 days, or the ecosystem has no version comparator.

Each row shows the Project and Environment, the scan, the package the advisory names with its version, the CVE, the findings on the wrong package, and the state of the derived finding. Choose a Project in the dropdown and select **Apply** to narrow the list; **Clear** removes the filter. For `admin` and `sec_admin` a band above the strip says whether derived findings are on and links to **Retroactive actions**.

When there is something to list, the page also has the table **Package in no scan, version unknown**: the packages the advisory names that no scan of the project reports and that sit in another group than the closed finding, with the closed findings they belong to. Nothing is opened for them.

## Derived findings lifecycle {#derived-findings-lifecycle}

- They live in a test named *Derived findings* in each Environment, so a normal CI upload never closes them.
- The SLA clock starts at the date of the oldest finding on the wrong package. For a package in no scan, the finding is dated at the earliest day the content check closed the findings it came from, but its SLA clock starts on the day the derived finding is opened, so it is never born past its deadline.
- A derived finding closes by itself when a later scan has the package at a fixed version, or when the scanner starts reporting the CVE on the package the advisory names. It is reopened if the vulnerable version is in a scan again. If a person reopens one, it is not closed again automatically.
- A derived finding for a package in no scan closes as a duplicate when the advisory's package shows up as an open scanner finding of the same CVE in the project, and as mitigated when no finding it came from is still closed by the content check, or when the project now scans that package and every scanned version is outside the advisory's ranges. When a later import replaces a source finding and the content check closes the new one, it is added to the derived finding; if the dashboard had closed the derived finding as mitigated, that same finding is reopened. One that a person closed, a duplicate and a withdrawn one are not reopened.
- AI auto-triage and awaiting-fix acceptance skip derived findings. Issue rules open no issue for a package relocation or package-not-in-any-scan finding.
- Turning the switch off stops new ones. Existing derived findings stay open and still close when their package is upgraded.

Scanner silence alone does not close a relocated finding. A fresh component inventory can prove that its package
is absent or at another version; without an inventory, observing another version in the source streams also proves
a replacement. Missing evidence keeps the finding open. A fresh inventory and fresh advisory evidence can reopen
an automatic mitigation on the same row. They can also reopen an automatic duplicate when the scanner import closed
its replacement finding; a person's closure is preserved. Withdrawing Inventory Watch rechecks content-check closures
that depended on its risk record.

### Read the finding's origin {#why-this-finding}

The badge under a derived finding's title names its kind: **Derived · package relocation**, **Derived · package not in any scan**, **Inventory Watch**, or **CNA signal**. The CNA badge means Inventory Watch matched an installed version through an approved package mapping and CNA affected data; it does not infer a fixed version. Finding titles no longer carry the English derivation suffixes. Ordinary scanner findings keep their scanner badge.

Select the badge to jump to **Why this finding exists**. The card names the automation that opened it and its rule, links to up to five source findings with a count of the rest, lists the advisory identities, and explains where its version came from and what can close it. If a lifecycle decision was recorded, its latest outcome, actor and time appear there. An older finding without a creation event says that its creator was not recorded. Inventory Watch can have no source finding because its evidence is a kept component list.

Read the closure rule for that kind. Package relocation follows fresh component inventories, positive package-version observations in the source scan streams and fresh advisory ranges; a package in no scan follows scanner evidence in the Project and the content-check closures it came from. Inventory Watch follows the current component lists for its package version, with additional advisory, scanner and protection rules. A CNA signal closes only when readable current component lists no longer hold an affected version; scanner silence, missing or withdrawn CNA data and an unavailable mapping do not close it.

If current presence cannot be confirmed, the card says so. A package-in-no-scan finding supported only by a plain
shared Maven group carries **Version inferred · unverified**: its card names the observed source package and version.
Sharing a group alone does not establish installed presence or version alignment. Stronger dependency relations keep
their existing treatment.

The card links back to this lifecycle guide and to the finding's row on **Relocated risk**. Only an `admin` sees **Withdraw** in the card. Its confirmation and return to the same finding page are the same as withdrawing from the table.

The **Derived findings** table on the page lists them with the **State** **Open**, **Closed** or **Withdrawn**. A row for a package in no scan says "in no scan of the project" and how many findings closed by the content check it came from.

## Withdrawing derived findings {#withdrawing-derived-findings}

Only an `admin` sees the withdraw buttons.

1. Open the finding and select **Withdraw** in **Why this finding exists**, or find the **Derived findings** table on **Relocated risk**. The **Finding number** filter narrows that table to one finding.
2. Select **Withdraw** on a row, or tick the rows you want and select **Withdraw selected**. The confirmation names the selected count.
3. **Withdraw all** is a smaller action below the table. Its confirmation shows the count and covers every Project, including those outside your filters. It excludes Inventory Watch findings; withdraw those individually or through the selected rows.

A withdrawn derived finding is closed and is never opened again by imports or the nightly run. The findings on the wrong package become the only record of the CVE again. The withdrawal is written to the audit log.

## See also {#see-also}

- [Advisory and CPE checks](../threat-intel/advisory-and-cpe-checks.md)
- [Automatic risk rules](automatic-risk-rules.md)
- [Risk acceptance](risk-acceptance.md)
- [Settings reference](../administration/settings.md)
