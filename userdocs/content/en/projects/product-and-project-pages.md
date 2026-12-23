---
title: Product and project pages
type: concept
audience: [everyone]
verified: 0.9.10
updated: 2026-12-10
endpoints: [dashboard.product_detail, projects.project_page]
settings: []
enabled_by:
---

# Product and project pages

Monitor portfolio health, manage project components, and review environment lifecycles across product and project views.

## Product page {#product-page}

The product page provides a centralized overview of all projects belonging to a portfolio.

![A Product page with its Projects](../img/projects/product-page.png#only-light)
![A Product page with its Projects](../img/projects/product-page-dark.png#only-dark)

Open a product by selecting **Products** from the navigation sidebar and choosing a product name:

- **Metrics summary**: The top KPI strip highlights totals for **Critical**, **High**, **Active**, and **Mitigated** findings, alongside an overall security grade calculated across all active projects.
- **Quick actions**: The header provides **Product report** and **Evidence pack** for the people who may request them (see [Scan reports](../notifications/scan-reports.md) and [Using reports in an audit](../notifications/using-reports-in-an-audit.md#evidence-pack)), **DAST routing** for routing rules (with the number of open DAST findings no rule routes), **Scan templates** (scan settings written once that every Project of the Product inherits; see [Scan definitions](../scans/scan-definitions.md)), **Access Management** for role assignments, and **Settings** for portfolio-wide configurations.
- **DAST by host**: shown when the Product has DAST findings or uploads with visited-URL evidence. Lists each **Host** with **Last scan**, **Open findings**, **Routed** and **Unrouted** counts, alongside the visited-URL trend across recent uploads.
- **Aggregated Projects table**: Lists every component project with its designated **Owner**, **Developer**, **Active Issues** count, and **SLA Breaches**. Select **Settings** to open the component settings modal, or select **View** to navigate to the project page.

Selecting **Settings** on the product page opens the configuration modal:

- **Metadata**: Edit the product name and description.
- **Default Product SLAs (Days)**: Configure resolution timeframes by severity level (**Critical**, **High**, **Medium**, **Low** and **Info**). These values override global defaults for all component projects that inherit SLAs.
- **AI Review**: Choose whether automated false-positive and risk-acceptance analysis is enabled for the product (**Use Global Setting**, **Enabled**, or **Disabled**).
- **Default Product Risk Context**: Define baseline risk parameters that component projects can inherit for automated vulnerability prioritization:
    - **Business Criticality**: Assign business importance (**Criticality**).
    - **Data Classification**: Specify sensitivity levels.
    - **Compliance Scope**: Select applicable regulatory frameworks.
    - Exposure: Mark whether services are internet-facing or handle user authentication.

- **SCM Clone Token Override**: a **Clone Token** that replaces the global SCM token for the scans of every Project of the product. Leave it empty to use the global token; a Project can still set its own.
- **Default issue target for this Product**: shown to `admin` and `sec_admin`; sets a default issue tracker target inherited by Projects of the product that have no target of their own.

Saving the product settings needs maintainer access on the Product. Updating risk context parameters triggers an automatic recomputation of priority scores for all findings across the product.

## Project page {#project-page}

The project page serves as the operational home for a specific software component or repository.

![A Project page with its Environments](../img/projects/project-page.png#only-light)
![A Project page with its Environments](../img/projects/project-page-dark.png#only-dark)

Open a project by selecting its name on the product page or through global search:

- **Header and quick actions**: Displays the project security grade, SLA status badges, and project identifier. The **Scan** menu holds **Run scan** and **Schedule scan** (recurring scans) for people who may run scans, and **Scan definitions** and **Upload health** for everyone who opens the Project. Header buttons also let operators manage **Access**, open **Settings**, or create a **New finding**. The **Report** menu holds **Generate report**, **Project report**, **Compare**, **Schedule report**, **Evidence pack** and **Using reports in an audit**. The **More** menu holds the linked repository, the **Developer Guide**, **Export JSON**, **Suppressions XML** and the **Fortify filter**.
- **Components**: The **Components** button in the header opens the packages that the scans of the project's environments list, with their open findings. It can also download each environment's SBOM, with VEX. See [Components](components.md).
- **Upgrade plan**: The **Upgrade plan** button in the header opens, for each package, the version that closes its open findings, with the findings it closes and any open issue. See [Upgrade plan](components.md#upgrade-plan).
- **Licences**: The **Licences** button in the header opens the open-source licences that the scans of the project report, each with the verdict of the installation's licence policy. See [Open-source licence policy](../governance/licence-policy.md#project-licences).
- **Context summary**: Displays active business risk attributes and indicates whether the project inherits its context from its parent product.
- **Scan coverage**: a panel beside the severity mix lists the Project's scan streams by their latest import, with the **Late streams** and the **Recent rejected uploads (7 days)**. Streams from platform scans show the scanner name with a **Run scan** badge linking to the scan page. See [Scan coverage](scan-coverage.md).
- **Environments table**: Displays each deployment environment (such as production or staging) with its **Environment Name**, identifier, date range, and status. Selecting an environment filters the entire page to that specific target. The Environments card keeps its **Generate report** button.
- **Detailed Import History**: An expandable section tracking scan ingestion events, reporting tools, execution provenance (branches, commits, builds), and finding deltas (new, reactivated, untouched, and mitigated counts).
- **Findings table**: Displays active vulnerabilities with quick filtering by status (**Active**, **Mitigated**, **Accepted**, **False positive** and **All**), scanner tool, source and search query. A finding that the awaiting-fix rule accepted shows an **Awaiting fix** chip (see [Awaiting-fix acceptance](../governance/automatic-risk-rules.md#no-fix)).

## Delete a scan {#delete-a-scan}

Use this when a report was uploaded to the wrong place. It works for every scanner. The maintainer or owner of the Project, an `admin` and a `sec_admin` can do it.

1. On the project page, open **Detailed Import History** and select **Delete scan** on the row of the upload.
2. Read the preview. It counts the findings the scan first reported, how many are open, how many have an issue link and how many are under a risk acceptance. Findings that later scans of the same stream saw again are counted too, because a finding stays in the scan that first reported it.
3. If a finding has an open issue or a risk acceptance in force, the page names it. The link is removed; the issue stays open in the tracker. Tick the second box to agree.
4. Tick the first box and select **Delete scan**. The deletion is recorded in the audit log with the counts and cannot be undone.

The preview also says what the stream shows afterwards. If you delete the latest scan, the stream's latest scan becomes the one before it, and a finding that the scanner still reports comes back as new at the next upload.

## Repository addresses and proposals {#repository-addresses-and-proposals}

Each environment maintains a repository address used for automated issue tracker connections, scan runner clones, and source code verification.

- **Authority rules**: To prevent unauthorized credential usage, setting or modifying a repository address on a host with a configured connection requires project owner, `admin`, or `sec_admin` privileges. Maintainers may set addresses only on hosts without connections.
- **Proposed address from CI**: When an automated CI scan uploads results naming a repository address that differs from the currently configured address, the dashboard preserves the existing verified address and records the uploaded address as a proposal.
- **Deciding on proposals**: A banner displays on the project page detailing the **Current** address and the **Proposed** address. An owner, `admin`, or `sec_admin` can choose **Accept** to update the environment address, or **Dismiss** to reject the proposal. Until accepted, workflows continue using the current address.

## Project settings modal {#project-settings-modal}

Project maintainers, owners, and administrators can open **Settings** from the project header:

![The project settings window](../img/projects/project-settings.png#only-light)
![The project settings window](../img/projects/project-settings-dark.png#only-dark)

- **Project Lifecycle**: Mark whether a project is **Out of development**. Projects flagged as out of development continue to import scans, but their findings are excluded from organization-wide metrics, security scores, and executive reports.
- **Deduplication Settings**: **Enable Deduplication**, and the **Deduplication Scope**: **Environment Scope** or **Project Scope**.
- **AI Review Mode**: **Use Global Setting**, **Enabled** or **Disabled** for this project.
- **Risk Context**: Toggle whether to inherit business risk context from the parent product (**Inherit from Product**) or configure custom project-level criticality, data classification, and exposure settings.
- **SLA Configurations (Days)**: Resolution timeframes per severity (**Critical**, **High**, **Medium**, **Low** and **Info**) for this project; an empty field follows the product or global SLA.
- **SCM Clone Token Override**: A **Clone Token** for scans of this project, used instead of the product's or the global one.

The project name, description and contacts are not in this window; the owner and developer shown on the page come from the access grants (see [Project management](project-management.md)).

## See also {#see-also}

- [Welcome](../index.md)
