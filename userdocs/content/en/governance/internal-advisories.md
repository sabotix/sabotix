---
title: Internal advisories
type: how-to
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: [internal_advisories.index, internal_advisories.new, internal_advisories.detail, internal_advisories.edit, internal_advisories.preview, internal_advisories.publish, internal_advisories.withdraw, internal_advisories.link_cve, cve.cve_detail]
settings: [INVENTORY_MATCH_FINDINGS_ENABLED]
enabled_by:
---

# Internal advisories {#internal-advisories}

An internal advisory is a record of a vulnerability that the security team writes in the dashboard itself, for the case where no public advisory feed carries it yet. It gets the id `INT-<n>` (for example `INT-7`) and names the packages and version ranges it affects. Once it is published, Inventory Watch compares those ranges with the component lists the dashboard keeps and opens a finding in every environment that holds an affected version.

Use one when you know about a vulnerability before any feed does, for example a zero day that a vendor has told you about, or a flaw in a package your teams built. When a feed carries the vulnerability, you do not need one: the feed's advisory does the same work.

## Before you start {#before-you-start}

- Only administrators and security administrators write, publish, edit and withdraw internal advisories. Managers read every advisory and change nothing. Everyone else reads only the published advisories that touch a project they hold a grant on ([What a reader sees](#reader)).
- Opening findings is a separate switch. **Inventory Watch: open findings from the kept component lists** (`INVENTORY_MATCH_FINDINGS_ENABLED`) is off until an administrator turns it on in the advisory settings. While it is off, publishing stores the advisory and opens no finding.
- Inventory Watch reads the component lists that scans upload. A project that uploads no component list (SBOM or a scan with a package list) is never matched. See [Components](../projects/components.md).
- Everything you type is stored as text and shown as text. No formatting or HTML in it is interpreted.

## Open the list {#list}

In the sidebar, select **Governance › Internal advisories**. The entry is shown to administrators and security administrators only; managers and other people open an advisory from a link, such as the one on a finding that Inventory Watch opened from it.

The list shows the newest advisories first, with the columns **ID**, **Title**, **Status**, **Severity**, **CVE**, **Affected packages**, **Open findings**, **Closed** and **Published**. An advisory has one of three statuses: **Draft**, **Published** or **Withdrawn**. A severity that was not entered reads **Not rated**, and a CVE that was not entered reads **None yet**.

## Write an advisory {#write}

1. On the list, select **New internal advisory**.
2. Fill in **Title** (required, at most 200 characters). Everything else on the top of the form is optional:
    - **CVE (optional)**: `CVE-YYYY-NNNN`. A zero day often has none yet; leave it empty and add it later ([Link a CVE later](#link-cve)).
    - **Severity**: Critical, High, Medium or Low, or leave it unrated.
    - **CVSS score**: a number from 0.0 to 10.0. **CVSS vector**: the vector string, without spaces.
    - **Description**: free text, up to 20,000 characters.
    - **References**: one http or https address per line, at most 20. They show as links on the advisory page.
3. Fill in **Affected packages**, at least one row ([below](#affected-packages)).
4. Select **Save draft**. The dashboard checks every field and every row, and names the first problem it finds. The form opens three empty rows; to add more, save, and empty rows are added again.

A draft affects nothing: it opens no finding, and only administrators, security administrators and managers can see it. You can edit a draft any number of times. There is no delete; a draft you no longer need stays a draft.

### Affected packages {#affected-packages}

Each row says that a package, in one ecosystem, is affected in some versions. A row has four fields:

| Field | What to enter |
|---|---|
| **Ecosystem** | The package registry: `npm`, `pypi`, `maven`, `nuget`, `go`, `crates.io`, `rubygems` or `packagist`. Also `jdk` for a Java runtime, and the operating-system keys that your component lists already hold (for example `debian` or `amazon:2023`). Any other ecosystem is refused. |
| **Package** | The package name as your component lists spell it: `group:artifact` for Maven, `@scope/name` for npm. Letter case does not matter, and for PyPI neither do `-`, `_` and `.`. |
| **Version range** | For example `>=1.0.0, <1.4.2`, `== 1.3.0` or `<2.0`. A clause is an operator and a version; separate clauses with a comma. |
| **Fixed in** | The first fixed version, if there is one. |

Some rules to know:

- A row with neither a range nor a fixed version means every version of the package. That is your own statement and it matches, unlike a feed record without a range.
- The dashboard tries every range against the versions it contains and refuses a row it cannot read. A range it could not read would otherwise match nothing, without telling you.
- Operating-system packages are compared in their package manager's order (rpm, dpkg), with the version written the way the package manager writes it, for example `1:2.34-52.amzn2023`. Alpine-family (apk) versions are matched exactly: write the range as `== 1.2.4-r1` and leave **Fixed in** empty.
- A `jdk` row names its vendor as the package: `corretto`, `temurin`, `semeru`, `oracle`, `zulu` or `openjdk`. Versions are compared as Java does.
- A row that repeats an earlier row of the same ecosystem, package and range is refused. A form takes at most 200 rows.

## Preview the matches {#preview}

On the advisory page, select **Preview matches** before you publish. The page shows what Inventory Watch would do with the advisory right now, and writes nothing and sends nothing.

- The counters **Environments**, **Components**, **Would open** and **Would not open**.
- **Affected projects**: for each project, its owner and, per environment, the **Matches** and how many **Would open**.
- **Why some would not open**, with a count per reason: **Already a finding** (Inventory Watch or an earlier run already holds one), **The scanner reports it already** (the environment's own scan has the finding open), **A person decided it already** (someone closed the scanner's finding as a false positive, a risk acceptance or out of scope, and that decision stands) **Component list is stale** (the only lists that hold the package are older than 30 days) and **Not installed (lock file only)** (see below).
- A note when a listed version could not be compared with the range.
- A band that says whether publishing would open the findings at once (the switch is on) or only store the advisory (the switch is off).

If the preview shows no project at all, no component list holds a version that your rows cover. Check the ecosystem and the package spelling first.

## Publish {#publish}

On a draft's page, select **Publish** and confirm. One person publishes; there is no second approval. The preview, the audit log and the withdrawal that takes effect at once are the safeguards.

Publishing does three things in one step:

1. The advisory becomes **Published**, and the page records who published it and when.
2. Its rows become part of the advisory data that Inventory Watch matches, next to the feed's rows.
3. With the switch on, Inventory Watch opens the findings now, instead of waiting for the nightly run. The message after publishing says how many it opened, or that the switch is off, or that it could not open them just now and the nightly run will.

A publication, an edit of a published advisory and a withdrawal each go to the audit log with the person who did it.

## How an advisory matches components and findings {#matching}

Inventory Watch compares the newest component list of every scan stream with the rows of the published advisory. A package matches when it has the same ecosystem and the same package name as a row and its version is inside the row's range (or the row has no range and no fixed version). It does not wait for the environment's next scan, and it does not need the environment's own scanner to know the vulnerability.

For every match the dashboard opens one finding in that environment, unless one of the reasons in the preview applies. The finding:

- has the tag `internal-advisory`, and says on the finding page, in the Inventory Watch card, that it was created from the internal advisory, with a link to it;
- takes its severity from the CVE's merged CVSS score when the dashboard has one, otherwise from the severity you entered, otherwise from the highest open scanner finding of that CVE anywhere in the installation, and otherwise it is Medium and tagged `severity:unrated`;
- starts its SLA on the day it is opened, and sends no notification when it is opened.

An advisory without a CVE is keyed by its own id. Its findings carry no CVE, and no scanner can confirm them; they close only when the advisory itself changes. An advisory with a CVE shares one match with the feed's rows for that CVE: a package that both name is one finding, judged over the union of the ranges.

The nightly run and the check after each import open findings for new matches the same way, as long as the switch is on. If it was off when you published, a scoped run on **Retroactive actions** can apply the advisory later ([Job health and audit](../administration/job-health-and-audit.md#retroactive-actions)).

**Not installed (lock file only).** Dependency-Check reads a lock or requirements file without its environment markers or dependency groups, so it can list a package the image never installs (for example a line for another Python implementation, or a documentation-only group). When only Dependency-Check's lists hold a package, and the same environment has a current list from another scanner that covers the ecosystem (Trivy, for instance) and that list does not hold the package in any version, the dashboard does not open a finding and counts it as **Not installed (lock file only)**. An environment where Dependency-Check is the only scanner is not affected, and a finding that is already open is not closed by this rule.

## Change a published advisory {#edit}

Select **Edit** on the page. Changes to a published advisory apply at once, and the page's form says so.

- A range that gets wider opens findings for the environments it now covers.
- A range that gets narrower, or a row that is removed, closes the findings that it no longer covers as out of scope.
- The CVE of a published advisory cannot be changed in the form. If it had none, link one ([next section](#link-cve)).
- **Save and apply** saves the changes. A withdrawn advisory cannot be edited.

## Link a CVE later {#link-cve}

When the vulnerability gets its CVE, open the published advisory and use the **Link a CVE** card on the right: enter the CVE in **The CVE this vulnerability was given** and select **Link CVE**.

The advisory's rows then join the feed's rows for that CVE, and the findings of the advisory take the CVE in the same step. Where an environment already holds a finding for that CVE (the feed came first), the advisory's finding closes as a duplicate of it. The message after linking says how many findings took the CVE and how many were closed as duplicates. A linked CVE cannot be changed. A draft takes its CVE in the form, not here.

## Retire an advisory {#withdraw}

When the advisory is wrong or no longer needed, open it and use the **Withdraw** card: write the reason in **Reason (required)** (up to 2,000 characters) and select **Withdraw advisory**, then confirm.

- Only a published advisory can be withdrawn. A draft is not withdrawn; leave it, or edit it.
- The advisory becomes **Withdrawn** and keeps its text, its rows and your reason on the page, where administrators, security administrators and managers read it.
- Its rows stop being matched, and Inventory Watch closes its findings as out of scope at once. A finding that a person reopened stays open.
- A withdrawn advisory cannot be edited, published again or deleted. To correct it, write a new one.

## What a reader sees {#reader}

| Who | What they see |
|---|---|
| Administrator, security administrator | Every advisory in every status, with the buttons for writing, previewing, publishing and withdrawing. |
| Manager | Every advisory in every status, read only: no button changes anything. |
| Anyone else | Only a **Published** advisory that has at least one Inventory Watch finding in a project they hold a grant on. They see its description, affected packages, references and the findings of their own projects. Anything else answers "not found", and does not confirm that the advisory exists. |

On a published or withdrawn advisory's page a strip shows **Opened**, **Open** and **Closed**: the findings Inventory Watch has opened for it (the ones an administrator took back included), how many are still open and how many are closed, counted over the projects the reader may see. The **Findings** card lists, per project and environment, **Open findings**, **Closed**, **All findings** and the date of the **Last change**. When some are closed, **Closed because** gives the count per reason: **Version changed or package gone**, **Taken over by the scanner**, **Advisory withdrawn or narrowed**, **Not confirmed by the scanner**, **A person's decision** (false positive, risk accepted, out of scope, mitigated or duplicate), **Taken back by an administrator** and **Other**. **Open these findings in the findings list** opens the findings list filtered to the advisory.

For administrators and security administrators, a band above the strip says when the switch is off and matches were not opened ("The switch is off: 3 matches were not opened."), with **Open the preview**. The page draws first and fills the band a moment later, because finding the matches runs the matcher. The **Record** card shows who created, published and withdrew it (administrators, security administrators and managers only), the CVSS vector and the withdrawal reason.

## Addresses of the form INT-<n> {#addresses}

An `INT-<n>` id works wherever the dashboard links a CVE or an advisory id. Opening `/cve/INT-7` (also `int-7` or `INT-007`) sends you to the page of internal advisory 7, which checks whether you may read it, as above. The advisory ids on a finding's Inventory Watch card use the same link. See [Security standards and CVE pages](standards-and-cve-pages.md).

## What an internal advisory does not do {#limits}

An internal advisory is the security team's early warning, not a vendor's record, so it opens findings through Inventory Watch and decides nothing else. It does not change a feed advisory's verdict on a CVE page, it is not evidence for the AI review, it does not dismiss or suppress any finding, and its **Fixed in** version is not used as an upgrade target. A scanner never learns a CVE from it either.

## See also {#see-also}

- [Security standards and CVE pages](standards-and-cve-pages.md)
- [Components](../projects/components.md)
- [Job health and audit](../administration/job-health-and-audit.md#retroactive-actions)
- [Finding page](../findings/finding-page.md)
