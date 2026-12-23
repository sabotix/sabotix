---
title: CPE checks
type: concept
audience:
  - sec_admin
  - admin
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - config.settings
  - config.cpe_mapping_create
  - config.cpe_mapping_update
  - config.cpe_mapping_active
  - config.cpe_mapping_delete
  - projects.finding_details
settings:
  - CPE_CHECK_ENABLED
  - CPE_NVD_FETCH_ENABLED
  - NVD_API_KEY
enabled_by:
---

# CPE checks

Dependency-Check often ties a package to a CVE only through an NVD CPE. This page describes the CPE check, which tests that match, and the CPE mappings an administrator approves. The advisory identity and content checks are on [Advisory and CPE checks](advisory-and-cpe-checks.md).

## CPE check {#cpe-check-and-mappings}

Dependency-Check often matches a package to a CVE only through an NVD CPE, and distinct products share names. For these findings, when no advisory names a package, the CPE check tests the match against the package's own code, its source repositories, its version scheme and other evidence. **CPE check** is off by default and observe only: it shows a result and changes no finding.

The result is a chip inside the **Advisory Package Identity** card of a **No Local Advisory** finding: **Refuted by code**, **Refuted by reviewed mapping**, **Refuted**, **Likely a different product**, **Suspect**, **Confirmed at package level**, **No evidence either way**, or **Cannot check** with the reason. The card shows the verdict chip and the lead reason; the evidence lines and other reasons sit in a closed **Details** section. A different package name is never used as evidence.

A CPE that Dependency-Check built from a pip extras name is not the package's CPE. For a requirement such as `example-lib[google-drive]==1.2.3`, Dependency-Check builds a CPE like `google:drive` from the extras name, with the requirement's own version, and NVD then matches it to CVEs of that other product. The card shows such a CPE with the line "This CPE was built from a pip extras name of the requirement, not from the package: shown, never used to decide." The check does not examine it, and its CVEs no longer tie that product to your installation. A finding whose every matched product was built this way reads **No evidence either way**, with that reason. A CPE of the package itself (`example-lib`), a name without extras and a CPE of another version are as before.

The card can also show a line that starts with "Product history": what the advisories of the other CVEs that NVD ties to the same product were tied to. It is context about the product, not evidence about this CVE, and it never changes the result. When the dashboard holds no NVD product map, the line says "Product history could not be read: there is no NVD product map." The intel feed's NVD section fills the map, and so does an NVD JSON 2.0 upload under **NVD records**. While the check is on, **More filters › CPE check** filters by the result.

For a refuted or likely refuted result, a person with developer access or higher on the Project, an `admin` or a `sec_admin` answers it on the finding page's [Decision card](../findings/finding-page.md#decision-card): **Mark false positive** (with **This artifact**, every CVE of the same artifact the check refutes; the card lists them before you confirm) or **Valid — keep open**, with a reason. To disagree with the CPE check alone, open its **Details** and choose **This check is wrong — record it without changing the finding**. A person closes; nothing closes by itself.

Settings in the section **CPE check**:

- **Check NVD CPE matches** (`CPE_CHECK_ENABLED`), changed by an `admin` or `sec_admin`.
- **Fetch NVD records of the checked CVEs daily (05:15)** (`CPE_NVD_FETCH_ENABLED`, off by default) asks the NVD API for those CVEs in the nightly threat intel chain and needs outbound access. Without it, upload official NVD JSON 2.0 files under **NVD records**; a Dependency-Check report also brings the NVD entries it used, which are shown but never close anything.
- **NVD API key** (`NVD_API_KEY`), optional, changed by an `admin`. NVD allows more requests with a key. It is sent only to NVD and is never shown again.

The same section also has the switch for the NVD descriptions shown on CVE pages; it does not change the check. See [Standards and CVE pages](../governance/standards-and-cve-pages.md).

The **CPE check readiness** card shows whether the check is **Ready**, **Incomplete** or **Blind** and what is missing.

### Approved CPE mappings {#administrator-approved-cpe-mappings}

An `admin` or `sec_admin` can state that a package is a given CPE product.

1. Open **Settings › Advisory** and find **CPE package mappings**.
2. Choose the ecosystem (Maven, PyPI or npm), enter the **Package** (Maven: `groupId:artifactId`, or `groupId:*` for a whole group; PyPI and npm: the exact name), the **CPE vendor** and **CPE product**, an **Evidence URL (required)** and a **Note**, then select **Add mapping**.
3. A row can be edited (evidence and note only), disabled or enabled, or removed. To change the package or product, remove the mapping and add the right one.

A mapping is a claim about identity, not evidence from code. The CPE check uses it from its next run, and it is shown on the finding with its evidence link.

## See also

- [Advisory and CPE checks](advisory-and-cpe-checks.md)
- [Threat intelligence sources](sources-and-feed.md)
- [Findings workbench](../findings/workbench.md)
- [Settings reference](../administration/settings.md)
