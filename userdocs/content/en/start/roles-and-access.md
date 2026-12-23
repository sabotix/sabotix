---
title: Roles and access
type: concept
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: [config.product_access, config.product_type_access]
settings: [KEYCLOAK_MANAGER_GROUP]
enabled_by:
---

# Roles and access

The dashboard separates privileges into global application roles and project-level access grants.

## How access is structured {#how-access-is-structured}

The dashboard uses a two-tier authorisation model:

1. **Global application roles** define what administrative pages you can open, which settings you can edit, and whether you bypass project boundary checks. Application roles are assigned from your identity provider groups when you sign in through Keycloak.
2. **Project access levels** define what you can view, change, or approve inside individual products and projects. Access levels apply to specific assets through direct assignments or team memberships.

--8<-- "_generated/roles-table.md"

## Application roles {#application-role-details}

Every account holds exactly one application role. A deactivated account keeps no role and cannot sign in. API tokens it created continue to work until revoked, except self-service tokens, which stop working with the account (see [API tokens](../administration/api-tokens.md#self-service-tokens)).

- **Admin** (`admin`): Has full administrative privileges across the entire dashboard. Administrators act as **Owner** on every product and project, can configure all system and security settings, manage users, and review audit logs.
- **Security Admin** (`sec_admin`): Leads security governance across the organization. Security administrators have cross-project visibility and bypass resource boundary restrictions. They can approve risk acceptances, triage findings globally, and configure security settings across four dedicated categories: AI review, SIEM, Scans, and Advisory, and can switch Dependency updates on under Integrations › Connected features. Clearing a legacy integration credential on Integrations › Connections is for administrators only. System administration tasks such as mail transport and identity provider configuration remain restricted to administrators.
- **Manager** (`manager`): A read-only role for people who need the whole picture and change nothing. A manager sees every product and project, as administrators and security administrators do: the findings, the Weekly brief, the **Analytics** pages including **Operations metrics**, **Dependency updates**, the **Issue tracking** report, scan reports and the settings pages in the **Settings**, **Integrations** and **Administration** sections (each marked **Read only**; Instance branding is not offered). Nothing a manager does can change data: every request that tries to create, edit, approve or delete something is refused, and the buttons for it are not shown. The only exceptions are the person's own preferences, such as the interface language, the hints and What's new. Project grants (direct, team or product) count for nothing, so every project opens at **Viewer**, and a manager has no **My queue**, **Triage queue** or **Review queue**, and no entries for user management, Instance branding, Licence or the audit log in the sidebar. The Scans entry holds the **Scan history** only (every scan, read-only): there is no Run scan button and no schedules or integration pages. By e-mail a manager receives only the weekly manager report. Members of the Keycloak group named in **Manager group** (`KEYCLOAK_MANAGER_GROUP`, default `manager`) get this role; if someone is also in the group of a higher role, the higher role wins.
- **Product Owner** (`po`): Designed for technical product leaders. Product owners also see the **Triage queue** link, **Project management** under **Inventory** and **Auto risk rules** under **Governance** in the sidebar. Unlike administrators, product owners do not possess a blanket access bypass; their authority over specific projects follows role-based access control grants.
- **User** (`user`): The baseline role assigned to developers and team members. Users participate in project workflows, view vulnerability metrics, and request risk acceptances according to their assigned project access levels.

## Project access levels {#project-access-level-details}

Assets are organised into parent products and individual projects. Within each project, your permissions depend on one of four access levels:

![The Direct Project Members card with a Maintainer and an inherited Owner](../img/start/access-panel.png#only-light)
![The Direct Project Members card with a Maintainer and an inherited Owner](../img/start/access-panel-dark.png#only-dark)

- **Viewer** (`viewer`): Read access. You can view projects, environments, scan history, and findings, and add finding notes. All authenticated users receive viewer access as a baseline across projects.
- **Developer** (`developer`): Active engineering access. You can change a finding's status (false positive, verified, risk acceptance request), edit tags, open tracker issues and start a manual scan where enabled.
- **Maintainer** (`maintainer`): Operational management access. You can edit project settings, configure the project's notifications, start manual scans where enabled, and approve risk acceptances when the project's approval rule allows.
- **Owner** (`owner`): Everything a Maintainer can do, plus Manage Access on the project: grant users and assign teams. Global administrators hold owner privileges across all projects automatically, and security administrators (`sec_admin`) can also grant and revoke access on the project access panel. Any change that would leave a Project or Product without an owner is refused unless made by an `admin` or `sec_admin`.

## Access resolution hierarchy {#access-resolution-hierarchy}

When you interact with a project or a parent product, the dashboard evaluates all your potential access paths and applies the highest granted rank:

1. **Global administrator override**: An account with the `admin` application role always receives **Owner** privileges on every product and project. A `manager` reads every project too, but only at **Viewer**: its grants are ignored, so steps 2 to 5 never raise a manager above Viewer.
2. **Direct project membership**: An explicit access grant assigned directly to your user account on the target project.
3. **Team project membership**: An access grant assigned to an operational team that you belong to, linked directly to the project.
4. **Direct product membership**: An explicit access grant assigned to your user account on the parent product, inherited across all child projects.
5. **Team product membership**: An access grant assigned to an operational team you belong to, linked to the parent product.
6. **Default baseline**: If no explicit direct or team grant exists, any authenticated account receives **Viewer** access.

Because the highest access grant wins, having **Developer** access inherited from a product team and **Maintainer** access granted directly on a specific project gives you maintainer permissions on that project.

## Separation of duties and governance {#separation-of-duties-and-governance}

Approval workflows enforce strict separation of duties:

- **Self-approval is blocked**: You cannot approve your own risk acceptance request or a revision you submitted. This restriction applies unconditionally to all accounts, including administrators and security administrators.
- **Security administrator approval**: Global administrators and security administrators can approve risk acceptance requests across any project, provided they did not create the request themselves.
- **Project-level approvers**: For other users, approval eligibility depends on the project's configured threshold (**Owner** or **Maintainer**). If a product is configured to require security administrator approval (`sec_admin_only`), only administrators and security administrators can approve, regardless of project rank. Requests covering findings from multiple projects require sufficient approval authority across every covered project.

## Empty access states {#empty-access-states}

The dashboard displays clean empty states rather than permission errors when your access scope contains no assets:

- On **Findings**, every signed-in account sees all findings; only **Triage queue** and **My queue** are limited to your projects.
- A **Manager** has no queues: **My queue**, **Triage queue** and **Review queue** do not appear in the sidebar, and a queue address opened by hand shows an empty page.
- On **Triage queue**, the view filters findings to projects where you hold **Maintainer** or **Owner** rank. If you do not have triage authority on any project, an empty queue notice appears.
- On **Manage Access** (`config.product_access` and `config.product_type_access`), project owners, administrators, and security administrators (`sec_admin`) can select **Grant User** to add individual members, **Assign Team** to grant access to operational teams, or revoke access. Any change that would leave a Project or Product without an owner is refused unless made by an `admin` or `sec_admin`.

## See also {#see-also}

- [Sign in and first look](sign-in-and-first-look.md)
- [Products and projects](../projects/concepts.md)
- [Risk acceptance](../governance/risk-acceptance.md)
