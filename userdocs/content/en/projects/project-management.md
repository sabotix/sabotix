---
title: Project management, access, and repository discovery
type: how-to
audience:
  - maintainer
  - owner
  - sec_admin
  - admin
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - config.config_products
  - config.product_access
  - config.product_type_access
  - config.discover_projects
  - config.index
settings: []
enabled_by:
---

# Project management, access, and repository discovery

Create and configure organizational projects, manage user and team access permissions, discover repositories from source control systems, and convert legacy project mappings.

## Before you start {#before-you-start}

- **Project management** opens for `admin` and `sec_admin`, and for anyone who is a maintainer or owner of at least one project; it lists only those projects.
- Creating and deleting products or projects requires the `admin` or `sec_admin` role.
- Editing an existing project requires the `admin` or `sec_admin` role, or `maintainer` or `owner` access to that specific project.
- Managing user or team access on a project requires `owner` access on that project or the `admin` or `sec_admin` role.
- Managing access on a portfolio requires `owner` access on that portfolio or the `admin` or `sec_admin` role.
- Repository discovery requires configured SCM connections (GitLab, GitHub, Azure DevOps, or Bitbucket) and the `admin` or `sec_admin` role.

## Managing products and projects {#products-and-projects}

Projects represent your scan targets, organized under Products (portfolios).

![The Project management page with the table of Projects](../img/projects/project-management.png#only-light)
![The Project management page with the table of Projects](../img/projects/project-management-dark.png#only-dark)

### Finding a project {#finding-a-project}

The table has the columns **Project**, **Product**, **Owner**, **Access**, **Dedup**, **AI Review** and **Actions**. Above it, type part of a name in **Search projects…**, choose a Product under **All Products**, and select **Search**; **Clear** removes both. The row's actions are icon buttons (hover for the name): **Manage Environments**, **Manage Access**, **Notification Settings**, **Risk Acceptance Approval Settings**, **Edit** and, for `admin` and `sec_admin`, **Delete**.

The search text and the Product choice stay after you edit or delete a project: the page returns to the same filtered list. Creating a project returns to the full list, so the new project is visible.

### Creating a project {#creating-a-project}

1. Open **Inventory › Project management**.
2. Select **Create Project** (`admin` and `sec_admin` only).
3. In the **Create New Project** window, enter the required **Project Name**.
4. Optionally fill in:
    - **Description**: Summary of the project purpose.
    - **Product**: The parent Product (portfolio). **No Product** leaves the project unassigned.
    - **Deduplication Settings**: How duplicate findings are handled.
5. Select **Create**.

The **Create New Project** window asks only for these fields. The other settings, including AI review and the business context, are set afterwards on **Edit Project**. Each field there has help text.

### Creating a Product {#creating-a-product}

Select **New Product** on the Project management page to add a Product. In the **Create New Project** window, **New Product…** creates a new Product and the project in one step. Both need the `admin` or `sec_admin` role.

### Business context and contacts {#business-context}

The **Create New Project** window has no business context fields. Open **Edit Project** from the project's row; its **Business Context (Prioritization Engine)** section has:

- **Grading Enabled**.
- **Criticality**: `None`, `Very Low`, `Low`, `Medium`, `High`, or `Very High`.
- **Internet Accessible**, **External Audience**, **Estimated User Records** and **Estimated Annual Revenue ($)**.

Select **Save Changes**. Changing these values re-scores the project's findings.

Contacts are not fields: the owner is the first user granted `owner` on the project, and the technical contact is the first user granted `developer` or `maintainer`. "First" means the earliest grant; when two grants were made at the same moment, the user id decides. Issues opened for the project are assigned to the technical contact and mention the owner and the other developers (see the GitLab integration page). Compliance scope and data classification are in the **Risk Context** section of the **Project Settings** window on the Project page.

### Editing and deleting projects {#editing-and-deleting}

- Editing: In the project's row, select **Edit** to change its name, description, Product, deduplication, AI review and business context. Moving a project to another Product needs `owner` access on both Products (a project with no Product: on the project and on the target Product), or the `admin` or `sec_admin` role; anyone else sees the current Product as plain text.
- Deleting: Administrative users (`admin` or `sec_admin`) can select **Delete**; it is not offered while the installation runs on a trial licence. Deleting a project permanently removes its environments, scans, and associated findings.

## Managing project and portfolio access {#access-control}

The dashboard enforces role-based access control with four project membership levels:

| Level | Permissions |
|---|---|
| `viewer` (**Viewer (Read-Only)**) | View findings, metrics, and reports; cannot modify findings or configurations. |
| `developer` (**Developer (Remediation & Notes)**) | Triage findings, request risk acceptances, start manual scans, and view project details. |
| `maintainer` (**Maintainer (Configuration Access)**) | Edit project settings, run manual scans, and configure auto risk rules for their projects. |
| `owner` (**Owner (Authorization Controls)**) | All maintainer rights, plus managing user and team access permissions. |

### Granting access to users and teams {#granting-access}

1. Open **Inventory › Project management**.
2. For a project, select **Manage Access** in its row. For a Product (portfolio), open the Product page and select **Access Management** there.
3. In the access panel:
    - To add users, select **Grant User**. In the **Grant Direct User Access** window, choose the **User Account(s)** and the **Capabilities Level**, then select **Save Grant**.
    - To add a team, select **Assign Team**. In the **Assign Operational Team** window, choose the **Operational Team** and the **Capabilities Level**, then select **Map Team**.
4. To change a level, grant the user or team again at the new level; to remove access, select **Revoke Access** (or **Unassign Team**).

### Portfolio access inheritance {#portfolio-inheritance}

Access granted at the portfolio level automatically inherits down to every project contained within that portfolio. An inherited membership cannot be revoked at the individual project level; it must be managed on the parent portfolio access panel. The panel says so: "Inherited permissions cannot be revoked here. Manage at the … level or select a higher role to override."

## Discovering and importing repositories {#repository-discovery}

Repository discovery lists the repositories your connected Source Code Management (SCM) platforms can see, suggests the names each one gets, and imports them in one transaction. Nothing is written until you import.

### Selecting an SCM connection {#selecting-connection}

1. Open **Inventory › Repository discovery**.
2. If multiple SCM connections exist, choose the desired source from the **Connection** dropdown and select **Show repositories**.
3. The dashboard queries the selected provider API:
    - GitLab: Lists every project the token can see: the account's memberships plus the internal and public projects of the instance. A project that is missing can be found with **Look up**, by its path.
    - GitHub: Queries account or installation repositories (via GitHub App or personal access token).
    - Azure DevOps: Queries projects and Git repositories across the organization; the table shows a **Project** column.
    - Bitbucket: Cloud lists the repositories of the connection's workspace; Data Center lists what the token can see. Both show a **Project** column.
4. Review the repository table. Each row shows the repository's visibility and its current status:
    - Visibility: **Private**, **Internal** or **Public · issues are not opened here**. Azure DevOps shows the project's visibility: **Private project** or **Public project · issues are not opened here**. **Archived** is shown as well. A public repository can be imported and scanned, but no issue is opened in it.
    - Status: **New** (not yet imported), **Imported** (already mapped to a project), `Imported, renamed on <provider> (matched by repository id)` (matched by repository identifier, but the repository path has changed), or **Imported (URI host differs)**.

If no repository source is connected, the page says how to connect one.

### Reviewing naming suggestions {#reviewing-names}

1. Select the repositories you want to import (up to 100 repositories per selection). **Select all** selects every repository in the list.
2. Select **Review selected repositories**.
3. The review screen displays provider-specific naming defaults designed to match incoming CI scan reports:
    - GitLab: Product = project namespace slug, Project = project path slug (63-character slug), Environment = Development.
    - GitHub: Product = repository owner, Project = owner-repo, Environment = Development.
    - Azure DevOps: Product = Azure DevOps project, Project = project-repository, Environment = Development.
    - Bitbucket: Product = Bitbucket project, Project = project-repository, Environment = Development.

The **Environment** field suggests the Environments the Project already has. The **New product name** field appears only for a new Product. Errors are listed at the top of the review screen, each linked to its row. You can leave any row out of the import.
4. You can edit any generated Product, Project, or Environment name on the review card before importing.

### Importing repositories {#importing-repositories}

Select **Import N repositories** at the bottom of the review page, where N is the number of repositories on it. The dashboard creates the corresponding Products, projects and environments, and stores each repository's identifier and web address.

## Legacy project mappings {#legacy-mappings}

The **Project mappings (legacy)** page (`/config`), open to `admin` and `sec_admin`, displays legacy GitLab monorepo path overrides. It is no longer in the sidebar; open it from the Configurations link in the breadcrumb of the **User management** and **Parsers** pages.

- Project-specific issue tracker destinations are now set in each project's settings, in the **Issue tracker target** section of the **Project Settings** window.
- Existing legacy mappings remain functional for issue creation until a project binding is established.
- Only an `admin` can select **Convert all to bindings** (or a row's **Convert to binding**) to turn existing mappings into issue tracker bindings.

## See also {#see-also}

- [Products, projects, and environments](concepts.md)
- [Roles and access permissions](../start/roles-and-access.md)
- [Integrations overview](../integrations/overview.md)
