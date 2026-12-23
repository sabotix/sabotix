---
title: Advisory and CPE checks
type: concept
audience:
  - sec_admin
  - admin
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - config.settings
  - projects.finding_details
settings:
  - ADV_CONTENT_CHECK_ENABLED
  - ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED
  - ADV_CONTENT_AUTO_DISMISS_ENABLED
  - ADV_DERIVED_FINDINGS_ENABLED
  - OS_KERNEL_HEADER_AUTO_FP_ENABLED
enabled_by:
---

# Advisory and CPE checks

A scanner names a package for a CVE. These checks compare that claim with the security advisories and the package's own code, and show the result on the finding. Most of them only show; a person decides, unless an `admin` switches an automatic rule on.

## Overview {#overview}

On a finding for a package or an operating system package, the **Advisory Package Identity** card answers one question: does an advisory for this CVE name the package the scanner reported? Further checks build on that answer:

- the package content check looks inside the artifact when the names alone do not settle it;
- operating system packages show their distribution and the distribution's own fix status;
- one optional rule closes kernel header CVEs that cannot apply to a container;
- the CPE check tests the match of a Dependency-Check finding that no advisory covers (see [CPE checks](cpe-checks.md));
- derived findings keep a CVE tracked when the scanner put it on the wrong package (see [Relocated risk](../governance/relocated-risk.md)).

The identity checks work on advisory data stored in the dashboard, and the card shows its date (**Data as of**). The switches are on **Settings › Advisory**, described at the end of this page.

## Advisory package identity {#advisory-package-identity-verdicts}

The card shows one of seven results:

- **Machine Verified Match**: the reported package is the one an advisory names, or a module of a known umbrella package.
- **Package Mismatch**: an advisory names a different package for this CVE. The card says which advisory and which package, and what is known about the named package in the same scan.
- **Mismatch candidate**: the advisories for this CVE name packages of other ecosystems only (see below).
- **No Local Advisory**: the dashboard holds no advisory that names a package of the finding's ecosystem for this CVE.
- **No Advisory Source**: an operating system package. No distribution's advisories are loaded, so the package was not compared. That says nothing about whether the finding is real.
- **Ecosystem Unknown**: the scanner did not give enough to tell the package ecosystem, so nothing was compared.
- **Undecided**: advisory data exists, but the name alone neither confirms nor refutes the match. The content check below can settle it.

![The Advisory Package Identity card on a Package Mismatch: the advisory and the package it names, the relocated risk and the content check](../img/threat-intel/verdict-card.png#only-light)
![The Advisory Package Identity card on a Package Mismatch: the advisory and the package it names, the relocated risk and the content check](../img/threat-intel/verdict-card-dark.png#only-dark)

Reviewed advisory enrichment can settle a name too. When it names a package for the advisory (a **CPE bridge** or a **package alias**) and that package is the finding's, a name that would read **Package Mismatch** or **Undecided** is kept: the card names the package and the kind of row, instead of saying that the CVE and the package match exactly. This data can only keep a finding open; it never closes one. The Advisory page counts the open findings it kept off a mismatch.

The findings lists can be filtered by this result under **More filters › Advisory**. The **Advisory mismatch** preset lists the mismatches.

On a **Package Mismatch**, a person with developer access or higher on the Project, or an `admin` or `sec_admin`, answers it with a reason on the finding page's [Decision card](../findings/finding-page.md#decision-card): **Mark false positive** or **Valid — keep open**; **This check is wrong** under the check's **Details** disagrees with this check alone. **Mark false positive** is not offered when this finding is the only record of the CVE in its test, because the package the advisory names is there at an affected version with no finding of its own; then **Valid — keep open** records the agreement and keeps the finding open. The answer is kept, and it is never replaced by a second one.

## Mismatch candidates {#cross-ecosystem-candidates}

A CVE can exist in several ecosystems. When the advisories name packages in other ecosystems only, for example Go and Maven packages while the finding is on a PyPI package, the result is **Mismatch candidate** and not a mismatch. Each distinct `ecosystem:name` is listed once with the advisory IDs as chips, and the card indicates whether they are in the same scan; the candidate's explanation sits under **Why?**.

Nothing closes on a candidate. A person with the same access as above, under the same restriction on the first choice, decides on the same [Decision card](../findings/finding-page.md#decision-card), with a reason. Filter for candidates with **More filters › Advisory › Mismatch candidate (other ecosystems)**.

## Package content check {#package-content-check}

A matching or mismatching name does not say whether an artifact carries another package's code. The content check compares the files of the finding's artifact with those of the advisory's package, for Maven, PyPI and npm. It shows only on a **Package Mismatch** or an **Undecided** result, as **Content check**, with one of these results:

- the artifact carries the advisory package's code: the finding is real, whatever the name says;
- the artifact carries none of it;
- it shares some code, or the artifacts could not be compared: a person decides;
- not checked: the check is off or has not reached this finding.

For npm only the finding's own package is read, and "none of it" means the advisory package is not bundled inside it. Only a compressed list of file paths is kept for each package version, never the artifact.

The check is off by default and has three switches, all in the section **Package matching and content check**:

- **Check package content** (`ADV_CONTENT_CHECK_ENABLED`) compares from the file lists already stored and from your package registry profiles. `admin` and `sec_admin` can change it.
- **Download packages from public registries** (`ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED`) lets it download from Maven Central, PyPI or npm when neither a stored list nor a profile has the package, and needs outbound access. Without it such a package stays undecided and nothing closes on it.
- **Mark false positive when the artifact carries none of the advisory package's code** (`ADV_CONTENT_AUTO_DISMISS_ENABLED`), changed by an `admin` after a confirmation window, marks such findings false positive. It never touches a KEV or urgent finding. Turning it off does not reopen them by itself: a finding is reopened when its content result changes.

Dependency-Check sometimes gives every jar of a library family the name of one of them, for example `spring-core` for the jar of `spring-aop`. When the scanned file (the finding's file path) is another artifact than the scanner's name, the check compares the file, not the name. The card says "The scanned file is … ; the scanner named it …", and the content result, and any closure that rests on it, is the file's own. Only whole artifact ids count: `netty-codec` is not `netty-codec-dns`. If the scanned file is itself one of the advisory's packages, at a version inside its vulnerable range or one that cannot be compared, the check never closes the finding and the card says so.

- When a recheck cannot fetch the files, the earlier result stays and the check tries again later.
- A closure the check made by name is checked once more under this rule. The daily run then reopens it, as the system, when the file's result is no longer "none of it". A finding that a person reopened, or took out of false positive, is not touched.
- With **Mark false positive when the artifact carries none of the advisory package's code** on, an open finding that the name kept open is marked false positive when its file carries none of the advisory package's code. Every other blocker still applies first.
- **Retroactive actions** has a card, **Content check closures whose scanned file is not the scanner's name**, for the closures made before.

A finding closed this way says so on its card. `admin` and `sec_admin` see the stored numbers on the findings lists under the **Advisory mismatch** preset, in **Advisory content check: dry run**, with **Compute now**. The last dry run's counts are also on **Settings › Advisory**, in the section **Package matching and content check**. They include the findings that name another artifact than their scanned file and the ones left to people because the scanned file is the advisory's own package.

## Operating system packages {#operating-system-packages-and-distribution-fix-status}

A finding on an operating system package from a container scan shows the **Operating system** (the distribution and release, such as Debian 12) and the **Distribution fix status**, as the scanner reported them: unknown, not affected, affected with no fixed package yet, fixed in a newer package version, under investigation, will not fix, fix deferred, or end of life. Older findings get this at their next scan import.

On the findings lists, **More filters › Distribution fix status** filters by it. The status is information for the person triaging: nothing is closed or accepted because of it.

## Kernel headers on `linux-libc-dev` {#linux-kernel-headers-false-positive}

In a container image, `linux-libc-dev` holds only the Linux kernel headers, and the container runs on its host's kernel. Trivy still reports kernel CVEs against it.

With **Mark kernel CVEs on linux-libc-dev in container images false positive** (`OS_KERNEL_HEADER_AUTO_FP_ENABLED`, off by default, changed by an `admin` after a confirmation window), those findings are marked false positive. It applies only to Trivy container image scans with no kernel package in the same scan, and never to a KEV or urgent finding or against a person's decision. A closed finding is reopened if the CVE joins KEV, the finding becomes urgent, a kernel package shows up in the scan, or the switch is turned off. If a person reopens one, the rule does not close it again.

Run it on the existing findings from **Retroactive actions** first: it shows a preview and takes a typed count, and the run can be undone. See [Job health and audit](../administration/job-health-and-audit.md#retroactive-actions).

## Maven jar names from Dependency-Check {#maven-jar-names}

Dependency-Check sometimes gives every jar of one library group and version the name of one artifact it matched in that group. For example, `spring-orm-6.1.1.jar` is reported as `spring-core`. The finding then carries a package name that is not the file's.

The dashboard names the finding after the jar that was scanned:

- This applies to a Maven dependency whose scanned file ends in `.jar`, `.war`, `.ear` or `.aar` and whose artifact is not the one the scanner named. The group stays the scanner's. The version stays the scanner's when the file's version is the same release, and is the file's own otherwise.
- Artifact names are compared whole, never by prefix: `netty-codec` and `netty-codec-dns` are different artifacts.
- The scanner's name is kept when the file name does not give a clear artifact and version (for example `log4j-1.2-api-2.17.1.jar`), for a shaded jar, and for a file that is not an archive.

An existing finding takes the new name at the next import of its stream. The dashboard updates the same finding: nothing is opened, closed or duplicated, and its SLA deadline does not change. Exports and reports show the new name, and the package content check compares the jar that was scanned. The import log counts the dependencies named this way. No setting controls it.

## The Advisory page {#advisory-settings}

**Settings › Advisory** is open to `admin` and `sec_admin`; some settings are read-only for a `sec_admin`. Its sections:

![The Advisory settings page](../img/threat-intel/advisory-settings.png#only-light)
![The Advisory settings page](../img/threat-intel/advisory-settings-dark.png#only-dark)

- **Advisory data**: whether OSV and GitHub advisories are synced daily, the ecosystems to sync and the OSV bucket address. **Upload** takes an OSV or GHSA bundle for a deployment without internet access, and **Fetch now** syncs at once.
- **Package matching and content check**: the switches above, and **Open derived findings on the package the advisory names**, described on [Relocated risk](../governance/relocated-risk.md).
- **CPE check**: the CPE switches, the **CPE check readiness** card and **NVD records**, described on [CPE checks](cpe-checks.md#cpe-check-and-mappings).
- **CPE package mappings**, described on [CPE checks](cpe-checks.md#administrator-approved-cpe-mappings).

## See also

- [Relocated risk](../governance/relocated-risk.md)
- [Threat intelligence sources](sources-and-feed.md)
- [Automatic risk rules and awaiting-fix acceptance](../governance/automatic-risk-rules.md)
- [Findings workbench](../findings/workbench.md)
- [Settings reference](../administration/settings.md)
