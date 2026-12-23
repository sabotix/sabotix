---
title: Home pages and global search
type: reference
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: [dashboard.index, dashboard.list_products, dashboard.developer_home, dashboard.secadmin_brief]
settings: [GRADING_ENABLED, EXCLUDED_TYPES, INCLUDED_PROJECTS]
enabled_by:
---

# Home pages and global search

What the pages you land on after sign-in show (Projects, Products, My Security and the Weekly brief), and what the search box in the top bar finds.

## Who sees which page {#before-you-start}

- **Projects** and **Products**: any signed-in user opens them and sees every project; the Projects page leaves out what the administrator's Filters settings exclude.
- **My Security**: the landing page of the `user` role, with its own **Work › My Security** link; other roles reach it at `/home`.
- **Weekly brief**: for users with the `admin`, `sec_admin` or `manager` role (the `manager` role only reads it).
- **Global search**: available in the top bar to all signed-in users; its **People** results are limited to `admin` and `sec_admin`.

## Projects overview {#projects-overview}

**Inventory › Projects** (`/`) is where `admin`, `sec_admin`, `manager` and `po` accounts land after sign-in. It lists every project with its risk figures.

![The Projects overview with the summary cards, the filters and the table of Projects](../img/start/overview.png#only-light)
![The Projects overview with the summary cards, the filters and the table of Projects](../img/start/overview-dark.png#only-dark)

### Summary cards {#summary-cards}

The cards at the top of the page count across all projects:

- **Active**: open findings (active, not mitigated, not false positive, duplicate, out of scope or risk accepted).
- **Critical** / **High**: open findings of that severity.
- **SLA Breached**: open findings past their SLA deadline under an enabled SLA policy.
- **Mitigated 30d**: findings fixed in the last 30 days.
- **Stale Scans**: projects never scanned or not scanned in the last 30 days.

The totals leave out projects marked out of development; the page names them under the cards. Each project's **Grade** (A–F) is in the table; it shows "—" when **Settings › Application › Grading › Security grade** (`GRADING_ENABLED`, default on) is off.

### Priority actions {#priority-actions}

**Now act** lists up to five projects, one row each, with the most urgent of: **Resolve an SLA breach** (**View breached findings** opens the project's breached findings), **Review known-exploited risk** (**Review exploitable findings** opens its KEV-listed findings) or **Triage critical findings** (**Open critical findings** opens its Critical findings). **Open priority queue** opens the findings list sorted by priority.

### Views and filters {#views-and-filters}

The switch above the table slices the projects:

- **All**: every project.
- **SLA breached**: projects with at least one open SLA breach.
- **Compliant**: projects with no SLA breach.
- **KEV exposed**: projects with at least one open finding on the CISA KEV list.
- **Stale**: projects never scanned or not scanned in the last 30 days.

Narrow the table with the **Product** dropdown, the **Project** name search and the **Person** search (the project's manager or technical contact), then select **Apply**; **Reset** clears them.

If an administrator set **Settings › Application › Filters › Excluded products** (`EXCLUDED_TYPES`), those Products' projects are left out of the Projects page; **Included project exceptions** (`INCLUDED_PROJECTS`) keeps a named project in despite its Product's exclusion.

## Products {#products-portfolio-directory}

**Inventory › Products** (`/products`) shows one card per Product: its description, a **N Projects** chip, and under **Associated Projects** each project with its manager and technical contact. **View** opens the project page; the Product name and **Manage Product** open the Product page.

## My Security {#my-security}

**Work › My Security** (`/home`) shows the findings of your own projects:

![The My Security page with the summary cards and the Fix These Now list](../img/start/my-security.png#only-light)
![The My Security page with the summary cards and the Fix These Now list](../img/start/my-security-dark.png#only-dark)

- Assigned scope: the projects you are granted directly, through a team, or through a grant on the parent Product.
- Cards: **Critical Risk**, **High Severity**, **Active Total** (open findings of your projects), **MTTR (Avg)** (org-wide, not only your projects), **False Positive Rate**, **Average Backlog Age** and **Backlog Aging Buckets**.
- **Security Trend (your projects)** charts **New Findings** against **Fixed Findings** over the **Last 12 Weeks**; **SLA Compliance** charts your projects' compliance; **Projects Breaching SLA** lists up to five of your projects with the most breaches.
- **Fix These Now (Top 10)**: ten open findings of your projects ordered by SLA deadline (those without an SLA last); **View** opens the finding.
- **Scanning Coverage Gap Notice** appears when one of your projects has no current Secrets or SCA scan.

## Weekly brief {#weekly-brief}

**Work › Weekly brief** (`/brief`) is the **Security Weekly Brief**, a one-page summary for `admin`, `sec_admin` and `manager` accounts:

- **Active Total**: open findings, with how many are new this week; a scanner's first import is shown apart as **+ N from newly connected scanners**.
- **Critical & High**, **Avg MTTR** (org-wide), **Security Score**, **False Positive Rate**, **Average Backlog Age**, **Backlog Aging Buckets**.
- **Remediation vs. Discovery Trend** (12 weeks) and **SLA Compliance Trend** (last 12 weeks).
- **Strategic Focus**: **Backlog Reduction**, **MTTR Target**, **AI Oversight**, and **Open Triage Queue**.
- **AI Review Accuracy & Trust Metrics (Last 90 Days)** and **Flagged AI Reviews (Needs Validation)**: the ten newest flagged AI reviews nobody has assessed; **Validate** opens the finding.

## Global search {#global-search}

The search box in the top bar (**Search projects, packages, developers, #finding…**; Ctrl+K or Cmd+K opens the same search as a window) shows results as you type; Arrow keys and Enter open one.

- **Vulnerability**: a CVE or GHSA id gives a **CVE page** result that opens the in-app CVE or advisory page; findings carrying that id are listed under **Findings** (up to five).
- **Products** and **Projects**: by name; a result opens the Product or project page.
- **Findings**: a finding id (`1042` or `#1042`) opens the finding.
- **Packages**: up to five packages from the current package lists of your projects whose name starts with what you typed, with the number of environments that hold each; a result opens the Components search for that package. A search for `java` or `jdk` also lists the **Runtimes** the Components overview shows. The last row, **Search components for …**, opens the Components search for what you typed.
- **People** (`admin` and `sec_admin` only): user accounts by name or e-mail; a result opens the developer profile.

## See also {#see-also}

- [Sign in and first look](sign-in-and-first-look.md)
- [Roles and access](roles-and-access.md)
- [Findings workbench](../findings/workbench.md)
