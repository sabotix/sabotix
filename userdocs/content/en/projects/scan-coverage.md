---
title: Scan coverage
type: how-to
audience: [sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - config.scan_coverage
settings:
  - COVERAGE_EXPECTED_CATEGORIES
  - COVERAGE_FRESHNESS_DAYS
enabled_by:
---

# Scan coverage

See, for every project, which kinds of scan have run recently and which are missing.

## Before you start

- The coverage matrix is for the `admin` and `sec_admin` roles. Any other role gets a 403.
- The **Scan coverage** card on a project page is described at the end of this page.

## Reading the scan coverage matrix

1. Open **Operations › Scan coverage**. The page is titled **Scan coverage**.

    ![The scan coverage matrix](../img/projects/coverage.png#only-light)
    ![The scan coverage matrix](../img/projects/coverage-dark.png#only-dark)
2. The header shows the two policy values: "Freshness: ≤ 30 days" (the number is your setting) and "Required:" followed by the required categories (SCA and Secrets by default).
3. The table has one row per project, under the column **Project Name**, and one column per scan category:
   - SAST: static analysis, for example Semgrep, SonarQube or Fortify.
   - SCA: dependency analysis, for example Trivy, Snyk, Grype or Dependency-Check.
   - DAST: dynamic testing, for example ZAP, Nuclei or Burp.
   - Secrets: secret detection, for example Gitleaks or Trufflehog.
   - SBOM: software bills of materials, for example CycloneDX.
   - IaC: infrastructure as code, for example Checkov or KICS. This column appears only when some project has a scan in it or when it is required.
4. **Active Tools** lists the scanners that have imported results for the project.
5. **Details** opens the project page.

A scanner the dashboard does not assign to one of these categories appears under **Active Tools** only.

## Coverage status indicators

Each cell shows the state of one category for one project:

- **Current**: a successful import within the freshness window.
- **Stale**: successful imports exist, but the latest is older than the freshness window.
- **Unverified**: the scans were imported without verification (older imports), so no successful run can be confirmed.
- **Failed**: there is no successful import and the latest one failed or was incomplete.
- **Missing**: no scan in this category and the category is required.
- **N/A**: no scan in this category and it is not required.
- **Partial**: a project with several environments whose environments are not all in the same state. At least one environment is Current or Stale, and another has no scan, a failed attempt or only unverified imports.
- **Run Failed**: shown next to **Current**, **Stale** or **Unverified** when the latest import failed or was incomplete. The earlier valid scan still counts.
- **Left out**: shown when the latest scan of the category ran from a saved scan definition that left something out, for example paths or severities. Point at it to see the definition and what was left out. See [Scan definitions](../scans/scan-definitions.md).

For a project with several environments, each category is judged for each environment on its own. **Current** or **Stale** means every environment is in that state. Any other mix reads **Partial** (or **Failed** or **Unverified**, when no environment has a current or stale scan).

### Why a cell reads as it does

Select the badge of any cell that reads **Partial**, **Missing**, **Unverified**, **Failed** or **Stale** to see why. The badge is a button with a dotted underline: it opens a small box next to it, works with the keyboard (Tab to the badge, Enter or Space) and on a touch screen, and closes with Escape or a click elsewhere. One box is open at a time. **Current** and **N/A** cells have nothing to open. The box gives the reason in one sentence:

- **Partial**: the environments by state, for example "Current in Development; No scan in Tag Release."
- **Missing**: the category is required by the coverage policy and no environment has a scan of it, with a link to **Coverage policy**.
- **Unverified**: only imports from before the completeness check exist, and the date of the last one.
- **Failed**: the status of the latest attempt, its date and, for several environments, the environment.
- **Stale**: the date of the last successful scan and the freshness window it is older than.

For a project with several environments the box also lists each environment with its state, the scanners that imported this category into it and the date of its last successful scan, for example "Development: Current (Trivy Scan, Oct 23, 2026)" and "Tag Release: no scan". An environment that only has other scans, for example Fortify from release tag pipelines, shows "no scan" for a category it has no scanner in.

The **Reading the matrix** card under the table has one line for each state, with the same badges as the cells. It is also where **N/A** is explained, once: the category is not among the required ones and no scan of it exists, with a link to **Coverage policy**.

## Configuring coverage policies

1. On the matrix page select **Change**, or open **Settings › Scans** and find **Coverage policy**.
2. Set:
   - **Required scan categories** (`COVERAGE_EXPECTED_CATEGORIES`): the categories every project is expected to have. A project without a fresh scan in one of them has a coverage gap. The default is SCA and Secrets.
   - **A scan counts as fresh for** (`COVERAGE_FRESHNESS_DAYS`): days, from 1 to 365. The default is 30. An older last successful scan no longer covers its category.
3. Save the page.

## Project scan coverage card

Every project page has a **Scan coverage** card on the right:

1. Open a project page.
2. The card lists the five most recently imported scan streams, each by its latest import: **Tool**, **Import** date, and the **Active**, **New** and **Closed** counts.
3. A stream that normally runs on a rhythm and has missed it shows a badge that starts with "Late:" and says how long it normally takes and how long ago it last ran.
4. **History** opens the list of every import.

## See also

- [Project management](project-management.md)
- [Product and project pages](product-and-project-pages.md)
- [Getting scans in](../scans/getting-scans-in.md)
