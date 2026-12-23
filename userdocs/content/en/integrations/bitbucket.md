---
title: Bitbucket connection
type: how-to
audience: [admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [integration_connections.new_connection, integration_connections.list_connections, integration_connections.edit_connection]
settings: []
enabled_by:
---

# Bitbucket connection

A Bitbucket connection lets the dashboard read Bitbucket Cloud (one workspace on bitbucket.org) or a Bitbucket Data Center installation: repository discovery, refs, trees and files, and dependency pull requests. Bitbucket has no issue tracker, so a Bitbucket connection never opens issues.

## Before you start

- You need the `admin` role. The **Integrations** entry is shown only to `admin`.
- The address must be https. Private networks are allowed; loopback, link-local and cloud metadata addresses are refused, after DNS resolution too.
- You need a token from Bitbucket (below).
- Issues for the projects whose repositories live in Bitbucket go to a Jira connection. Bind it in the **Issue tracker target** section of Project Settings; see [Jira connection](jira.md).

## Editions and addresses {#editions-and-addresses}

- Bitbucket Cloud: the address names the workspace, `https://bitbucket.org/<workspace>`. Use the workspace slug, not its `{uuid}`. An installation connects to one Bitbucket workspace: a second `bitbucket.org` connection is refused. Requests go to `https://api.bitbucket.org/2.0`.
- Bitbucket Data Center: the address is the installation as Bitbucket shows it, with its context path if it has one. A trailing `/rest` or `/scm` is removed. Repository addresses in both shapes find the connection: `…/projects/<KEY>/repos/<slug>` (web) and `…/scm/<key>/<slug>.git` (clone). Requests go to `<address>/rest/api/latest`. One connection per host.

The Data Center version is read first, without the token; an installation that answers only behind a login is asked again with the token. Below 8.0 the connection is refused and the token is never sent; below 9.0 the test shows a warning (out of Atlassian support) and the connection works.

## Authentication methods {#authentication-methods}

Every token is sent as `Authorization: Bearer`. There is no Basic user name and password.

- **API token (Atlassian account)**, Cloud: scoped, expires within a year, tied to a person. It starts with `ATATT…`.
- **Access token (workspace, project or repository)**, Cloud: tied to the workspace, not to a person. It starts with `ATCTT…`. Workspace and project tokens need a Premium plan. A workspace or project token sees every repository under it; a repository token sees one repository, so discovery lists one. Each level allows 25 tokens: use one per integration.
- **HTTP access token**, Data Center 8.0 or later: personal, project or repository. A project token is recommended.

App passwords no longer work: Bitbucket stopped creating them on 2025-09-09 and switched them off on 2026-07-28. The test says so when one is pasted. OAuth consumers are not offered.

## Required permissions {#scopes-and-permissions}

| Feature | Cloud API token | Cloud access token | Data Center HTTP token |
|---|---|---|---|
| Repository discovery | `read:repository:bitbucket`, `read:project:bitbucket`, `read:workspace:bitbucket`, `read:user:bitbucket` | `repository` (Repositories: Read) | Project: Read, Repository: Read |
| Refs, trees and files | `read:repository:bitbucket` | `repository` | Repository: Read |
| Manual scan (clone) | `read:repository:bitbucket` | `repository` | Repository: Read |
| Dependency updates | `read:pullrequest:bitbucket` | `pullrequest` (Pull requests: Read) | Repository: Read |

Without the repository scope there is no repository list, no branch or tag SHA and no manifest detection, a manual scan fails at the clone, and AI review cannot read files; the Dependency updates page is empty without the pull request scope. For an API token, without `read:workspace` and `read:user` the connection test fails at its workspace and token steps; without `read:project` discovery shows no project names. On Data Center a repository permission cannot be lower than its project's.

Give a token read scopes only. A token with scopes that write is accepted with a warning after the test.

The connection form has a **What this token needs** card with the same list and a **Copy** box you can send to whoever creates the token.

## Creating the token {#creating-token}

- Cloud API token: id.atlassian.com › Security › API tokens › Create API token with scopes, product Bitbucket, the scopes above and an expiry of at most one year. Copy it once.
- Cloud access token: Workspace settings › Access tokens (Premium), Project settings › Access tokens (Premium) or Repository settings › Access tokens, with the scopes above and an expiry date.
- Data Center: Project settings › HTTP access tokens, or your profile › HTTP access tokens, with the permissions above and an expiry. Paste this host's CA into the form when it is internal.

## Adding the Bitbucket connection {#add-connection}

1. Open **Integrations › Connections**.
2. Select **Add connection**, then choose Bitbucket under **Provider**.

    ![The new connection form with Bitbucket selected](../img/integrations/bitbucket-form.png#only-light)
    ![The new connection form with Bitbucket selected](../img/integrations/bitbucket-form-dark.png#only-dark)
3. Fill in the form:
    - **Edition**: Bitbucket Cloud or Bitbucket Data Center.
    - **Name**: shown on this page, on Connected features and in the audit log.
    - **Address**: see Editions and addresses. The host of a repository address is what finds this connection.
    - **API address**: derived for Cloud. Optional for Data Center: empty means `<address>/rest/api/latest`; set it only when a proxy serves the API elsewhere.
    - **Authentication**: the token kind of the edition.
    - **API token**, **Access token** or **HTTP access token**: paste the token. It is write-only: never shown again, and the audit log records `***`.
    - **Corporate CA (PEM)**: Data Center only. Most installations use an internal CA or a self-signed certificate: paste it here, for this host only. Cloud does not use it. TLS verification cannot be turned off.
    - **Capabilities**: **SCM**. The Issues box is greyed out: Bitbucket has no issue tracker.
    - **Enabled**: a disabled connection keeps its credential and nothing is called through it.
4. Select **Save**.

When you edit a connection, leave the token field empty to keep the stored one, or tick **Clear the stored credential**. If you change the address, the credential must be typed again.

## Testing the connection {#test-connection}

You can test before you save. **Test connection** turns on once the required fields are filled; until then the form lists what is missing. On edit, **Test without saving** checks your changes without saving them. Open the connection from **Integrations › Connections** and select **Test connection**. The list has a **Test** button too.

The **Test result** card lists the steps. The first one that fails ends the test.

- Cloud: **Token accepted** (`GET /2.0/user`, for an API token only: an access token is not a user and cannot call it), **Workspace visible** (`GET /2.0/workspaces/<workspace>`; a project or repository access token cannot read its workspace, which is a warning, not an error) and **Repositories visible**.
- Data Center: **Version read** (without the token), **Projects visible** and **Repositories visible**.

Below the steps the card shows **Answer**, **Rate limit**, **Token scopes**, one line per feature (available, missing, not confirmed or turned off) and warnings. Bitbucket does not list a token's scopes; it names them only when it refuses a request, so most features read as not confirmed until a step fails. Data Center reports no permissions for an HTTP access token: when the project and repository steps pass, it can read.

The chip names a failure as it does for GitLab: **Credential rejected**, **Access denied**, **Not found: check the API address**, **Rate limited**, **No answer**, **Refused** or **Address refused**. On Data Center, a redirect is a sign-in page: a wrong context path or a refused token.

## Scans from push events {#webhooks}

A push or tag webhook from Bitbucket can start scans. The switches are on the connection page; see [Scan triggers from push and tag events](issues-and-tracker-sync.md#scan-triggers-from-push-and-tag-events).

## Requests and rate limits {#rate-limits}

The dashboard makes the requests of one connection one after another: at least 0.1 seconds apart on Cloud, 0.25 on Data Center. After a 429 requests to the connection pause for the time Bitbucket gives, or for 300 seconds on Cloud and 15 on Data Center. Bitbucket Cloud allows about 1,000 repository requests an hour per token; when it reports the connection is near the limit, background reads pause for 15 minutes. The dependency pull request read stops after 100 requests on Cloud and 300 on Data Center, and carries on from where it stopped. These values are fixed in the code, not settings.

## See also

- [Integrations overview](overview.md)
- [Jira connection](jira.md)
- [Issues and tracker sync](issues-and-tracker-sync.md)
