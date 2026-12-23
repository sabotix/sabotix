---
title: Components
type: how-to
audience:
  - viewer
  - developer
  - maintainer
  - owner
  - manager
  - admin
  - sec_admin
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - components.project_components
  - components.component_search
  - components.component_coverage
  - components.component_export
  - components.environment_sbom
  - components.stream_sbom
settings: []
enabled_by:
---

# Components

The Components pages show the packages that your scans found installed in each environment. Use them to answer two questions: where a given package is installed, and which environments have no package list at all. A project's Components page can also download an environment's software bill of materials (SBOM), with the decisions on its findings as VEX.

## Before you start {#before-you-start}

- A package appears here only when a scan lists it. Dependency-Check and CycloneDX BOM scans list every package they read. A Trivy scan lists its packages only when it is run to list all of them; a Trivy [Run scan](../scans/manual-scans.md) of the repository does.
- Only the newest package list of each scan stream (one scanner in one environment) is shown. Older lists are history and do not appear. A stream that has not uploaded for more than 30 days is not shown at all (see [Streams that stopped uploading](#stale)).
- The pages show only what you may see. On a project's Components page that is the project, as on its project page. On the search and coverage pages you see only the projects you hold a grant on. Users with the `admin`, `sec_admin` or `manager` role see every project.
- These pages change nothing. The only record a download leaves is an audit entry.

## The Components page of a project {#project-components}

1. Open a project and select **Components** in the header.
2. Each row is one package at one version in one environment, even when several scanners listed it. The rows with the most open findings come first, then they follow package, version and environment. The columns are **Package**, **Version**, **Ecosystem**, **Environment**, **Scanners**, **Open findings** and **Last seen**.
    - **Open findings** counts the open findings of that environment on that package and version.
    - **Scanners** names every scanner whose newest list holds the package at that version, sorted by name.
    - **Last seen** is the newest scan date among those lists.
3. To look at one environment, choose it in the list and select **Apply**. Select **Clear** to show **All environments** again.
4. To look at one ecosystem, choose it in **Any ecosystem** and select **Apply**: a language such as `npm`, `jdk` for Java runtimes, or an operating system such as `amazon:2023`. The packages of a scanned image's operating system are listed with its distribution as their ecosystem, and a Java runtime carries a **Runtime** label. The environment's own operating system is written above the table, or under the environment's name, and is not a row.
5. An environment with no package list is never shown as an empty table. If the environment you chose has no list, the page says **No inventory** and explains which kind of scan fills it. What is installed there is unknown, so the page does not say that it is empty.

## Upgrade plan {#upgrade-plan}

The upgrade plan answers one question for a project: which version of each package closes its open findings. It reads the open package findings of the project's environments and writes nothing.

1. Open a project and select **Upgrade plan** in the header. If you chose an environment on the project page, the plan opens for that environment.
2. A band at the top sums up the whole plan: how many packages the plan upgrades, how many open findings that closes (and how many of them are critical or high), how many findings have no known fix, and how many name a fix at or below the installed version.
3. Each row is one package, however many versions of it are installed. The columns are:
    - **Package**, with its ecosystem (for example PyPI or Maven) as a small label.
    - **Installed**: one chip for each installed version the scans found, with the environments it is in, for example `10.1.54 · Tag Release`. The environments are left out when the page covers one environment. When the versions of a package have different targets, each chip also shows its own target.
    - **Target**: the smallest version that fixes every finding whose fix is known; when the versions have different targets, the highest of them. A **major** label means that the target is a higher major version than an installed version, so the upgrade may need code changes. The label is left out when a version cannot be read. When none of the package's findings has a known fix, the cell says **No known fix**. When the versions cannot be put in order, the cell has no target. Under the target, a small note says **Version order could not be read**, or how many findings have no known fix. A second note says how many findings name a fix at or below the installed version, and links to the package's findings.
    - **Closes**: how many open findings the target closes, then only the severities that have findings, and how many of them are listed as known exploited (KEV). Select the number to see the package's open findings on the project page, searched by the package name. A finding is counted once, even when the package has several versions.
    - **Issue**: the open issue for this package and version, when the issue tracker has one. Select it to open the issue in a new tab. The column appears only when a row on the page has an issue. The plan never creates an issue.
4. The rows with known fixes come first. Within them, rows that close known exploited findings come first, then rows by severity, from Critical down. Rows with no target come last.
5. To look at one environment, choose it in the list and select **Apply**. Select **Clear** to show all environments again.
6. Select **CSV** to download the same rows, one for each package and installed version, with the environments, the note and the issue in their own columns. The button appears only when the plan is small enough to export. Otherwise, choose one environment and try again.

The fix of a finding comes from the advisory data the dashboard holds, or from the fix version that the scanner reported for the finding. A version the dashboard cannot find is never guessed.

The two notes mean different things. A finding with **no known fix** has no fix version in any source, so the plan cannot help with it. A finding that **names a fix at or below the installed version** is different: the installed version is already as new as the fix, so the scanner most likely matched a version range that does not cover it, which is a likely false positive. Check such a finding in the scanner's advisory before you act. The plan leaves these findings out of the target and out of the **Closes** count. The CSV has a last column, **Fix at or below installed**, with their count.

When the scope has no open package finding, the page says so. When the scope has more open package findings than the page can plan, it shows no plan and asks you to choose one environment. A package finding with no component name or version is left out of the plan, and the page says how many.

## The overview {#overview}

In the sidebar, select **Components** in the **Inventory** section, below **Projects**. Until you search, the page shows an overview of the packages in your scope.

- Five tiles: **Packages** (distinct packages in the newest lists), **Environments with an inventory** (the count without one links to **Coverage gaps**), **Packages with open findings** (select it to list only those), **Ecosystems** and **Runtimes** (the Java installations; under the tiles, one link for each vendor and major version, such as corretto 21, searches where it is installed).
- A table with one row per package: **Package**, **Ecosystem**, **Versions in use** (the first five, then +N), **Projects**, **Environments**, **Open findings** with the highest severity among them, and **Licence** with your licence policy's verdict. The licence cell stays empty when no licence scan named the package.
- The packages with the most open findings come first, then the ones used by the most projects.
- To narrow the table, choose an ecosystem (or keep **Any ecosystem**), a Product (**All Products**) or a Project (**All Projects**), tick **Only with open findings**, and select **Apply**. The Product and Project filters also change the tiles.
- Select a package's name to search for it and see where each version is installed.

## Search the installed packages {#search}

1. In the sidebar, select **Components** in the **Inventory** section, below **Projects**.
2. Type a **Package name**. A name finds every package that starts with it, so log4j finds log4j-core and log4j-api. A name without a group also finds the Maven package with that artifact name, and a name without a scope also finds the npm package in any scope.
3. Optionally choose an **Ecosystem**, or keep **Any ecosystem**, and type a **Version range**. A version range needs an ecosystem. Write it as clauses separated by commas, each with one of the operators >=, >, <=, < or =, for example < 2.17.1. The comparison follows the version rules of the ecosystem you chose. A version that cannot be compared is still listed and marked as unreadable. The ecosystems include operating systems such as `debian:12` and `jdk`, whose name is the vendor, such as corretto. For an apk distribution such as Alpine, enter one exact version, not a range.
4. Select **Search**. Each row is one installation, with **Project**, **Environment**, **Package**, **Version**, **Ecosystem**, **Scanners**, **Open findings** and **Last seen**. The rows with the most open findings come first. The page shows how many installations it found.
5. If nothing matches, the page says that no current package list in your scope has the package. That is not proof that the package is absent: an environment with no list cannot say what it contains. The page links to **Coverage gaps** and says how many such environments you can see.

## Coverage gaps {#coverage}

**Coverage gaps** lists the environments that Dependency-Check or Trivy scanned in the last 30 days but that hold no current package list. An environment whose lists are all older than 30 days is one of them, and its **Package list** column gives the date of its last list. Each row shows **Project**, **Environment**, **Last scan**, **Scanner** and **Package list**. When no environment is in that state, the page says **No coverage gaps**.

A Trivy scan fills an environment only when it lists all its packages. To fill an environment, update its scan template and run the scan again.

## Streams that stopped uploading {#stale}

A scan stream that stops uploading (its scanner was removed, or its title or service was renamed) keeps its last package list, and what that list names may be gone. So the Components pages, the search and its CSV, the overview, the SBOM files and the **SBOM** menu use a stream's list only while the stream's newest list is no more than 30 days old. A project's Components page says **N scan streams have not uploaded for more than 30 days; their packages are not shown** and names those streams. An environment with only such streams shows **No inventory**. The findings of those streams stay as they were.

## Export a search as CSV {#export}

When a search has rows, **Export CSV** downloads the same rows as a CSV file. The file is written so that a spreadsheet does not run its text cells as formulas. Each download is recorded in the audit log.

A search with more than 50,000 rows is not exported: the dashboard refuses the download. Narrow the search with an ecosystem or a version range, then export again.

## Download an SBOM with VEX {#sbom}

An SBOM lists the components of an environment, in the CycloneDX 1.6 format, as one JSON file. With VEX, the same file also says what your decisions on the environment's findings mean for each component.

Anyone with at least developer access to the project, and users with the `admin` or `sec_admin` role, can download an SBOM. A viewer cannot.

1. Open the project and select **Components**.
2. Select **SBOM**. The menu lists each environment, with two choices under it: **SBOM with VEX** or **SBOM only**.
3. Choose one. The browser downloads the file, which is named after the project, the environment and the date.

The file lists the packages of each environment's newest lists, with their versions, ecosystems and the scanners that listed them. It names the project and the environment and the dates of the lists. Operating-system packages are components with rpm, deb or apk Package URLs that name the distribution, a Java runtime is a platform component, and the operating system is an operating-system component. With VEX, it also holds one entry for each finding on a package.

An environment with two or more scan streams also lists each stream, under its **SBOM with VEX** and **SBOM only** choices. A scan stream is one scanner's upload for one service, for example Trivy's report for `payments`. Each row names the scanner, the report title and the service. A stream's file holds only the packages that stream listed last and only that scanner. With VEX, it also holds only the findings that stream reported, and the decisions on them. To get every decision in the environment, download the environment's file.

A stream that does not report findings, such as a CycloneDX SBOM from Syft, has an empty VEX section. That means the stream has no findings of its own, not that its packages have no vulnerabilities. The file says so in its `secops:vex_scope` property. The dashboard builds the file from the package list it keeps. It does not keep the file you uploaded, so that file cannot be downloaded again.

The table shows what each decision says in the VEX file:

| Decision in Sabotix | What the VEX file says |
|---|---|
| Open, not verified | in triage: the finding is still being looked at |
| Open, verified by a person | exploitable, with the date a person verified it |
| Open, verified by a scanner, a CI job or an import | in triage: a scanner seeing the finding again is not a decision |
| Mitigated | resolved, with the date since which no scan has reported the finding |
| False positive | false positive, with the reason you gave |
| Risk accepted | exploitable, with the response will not fix, or can not fix when the dashboard accepted the risk because the upstream project has no fix. The file says who accepted the risk and when. The reason and the proof are not included. |
| Out of scope | not affected, without a justification |

An AI assessment never changes the VEX file: it is an opinion, not a decision. A duplicate finding is left out.

An environment with more than 50,000 components cannot be downloaded. The dashboard refuses the download; it never cuts the file short.

## See also {#see-also}

- [Product and project pages](product-and-project-pages.md#project-page)
- [Scan coverage](scan-coverage.md)
- [Getting scans in](../scans/getting-scans-in.md#scanners)
