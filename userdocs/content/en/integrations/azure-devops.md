---
title: Azure DevOps connection
type: how-to
audience: [admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [integration_connections.new_connection, integration_connections.list_connections, integration_connections.edit_connection]
settings: [INTEGRATION_WEBHOOKS_ENABLED]
enabled_by:
---

# Azure DevOps connection

An Azure DevOps connection lets the dashboard read Azure DevOps Services (dev.azure.com) or an Azure DevOps Server collection: repository discovery, refs, trees and files, dependency pull requests and, with **Issues** on, Azure Boards work items.

## Before you start

- You need the `admin` role. The **Integrations** entry is shown only to `admin`.
- The address must be https. Private networks are allowed; loopback, link-local and cloud metadata addresses are refused, after DNS resolution too.
- A new Azure DevOps connection starts with Issues unticked.
- You need a way to create the credential: an app registration in Microsoft Entra (Services only) or a personal access token.

## Editions and addresses {#editions-and-addresses}

- Azure DevOps Services: the address names the organization, `https://dev.azure.com/<organization>`. A legacy `https://<organization>.visualstudio.com` address is saved in its current form. An installation connects to one Azure DevOps organization: a second `dev.azure.com` connection is refused.
- Azure DevOps Server: the address names the collection as the server shows it, `https://<host>[:port]/<virtual directory>/<collection>`, for example `https://tfs.example.com/tfs/DefaultCollection`. One connection per collection host.

Azure DevOps has no separate API host: requests go to `<address>/_apis/…`, and every request names its `api-version`: 7.1 on Services, the version you choose on Server.

## Authentication methods {#authentication-methods}

- **Microsoft Entra service principal: client secret** (recommended for Services): short-lived tokens, and an identity that is not a person. Services only.
- **Microsoft Entra service principal: certificate**: the same, with a key and certificate instead of a secret. Services only.
- **Personal access token**: the only option on Azure DevOps Server. It is tied to a person and it expires. On Services, create it organization-scoped.

## Required permissions {#scopes-and-permissions}

A personal access token carries scopes:

| Feature | Scope | Without it |
|---|---|---|
| Repository discovery | `vso.project`, `vso.code` | Projects and repositories are not listed. |
| Refs, trees and files | `vso.code` | No branch or tag SHA and no manifest detection; AI review cannot read files. |
| Manual scan (clone) | `vso.code` | A manual scan fails at the clone. |
| Dependency updates | `vso.code` | The Dependency updates page is empty. |
| Issues (Issues on) | `vso.work_write` | Opening, commenting, closing and reopening issues is refused. |
| Issue read-back (Issues on) | `vso.work_write` | Polling the issues back reports a partial result. |

A service principal has no scopes. Its access level and its groups decide what it can do:

- Access level Basic (a Stakeholder cannot see repositories), and the Readers group in each project to scan.
- With Issues on, also the Contributors group in the projects that get work items.
- No Microsoft Entra application permissions are needed.

The connection form has a **What this token needs** card with the same lists and a **Copy** box you can send to whoever creates the credential.

## Preparing the service principal {#service-principal}

1. In the Microsoft Entra admin center, open App registrations › New registration, with no redirect URI. Note the Application (client) ID and the Directory (tenant) ID.
2. Under Certificates & secrets, upload a certificate (preferred) or create a client secret. Copy the secret value at once; it is shown only when it is created.
3. In Azure DevOps, open Organization settings › Users › Add users. Add the service principal by name, with the access level and groups above, only in the projects to scan.

For Azure DevOps Server, create a personal access token in the collection with the scopes above. Keep IIS Basic Authentication off on the server: a server that answers only with Windows authentication (NTLM or Kerberos) is refused.

## Adding the Azure DevOps connection {#add-connection}

1. Open **Integrations › Connections**.
2. Select **Add connection**, then choose Azure DevOps under **Provider**.

    ![The new connection form with Azure DevOps selected](../img/integrations/azure-devops-form.png#only-light)
    ![The new connection form with Azure DevOps selected](../img/integrations/azure-devops-form-dark.png#only-dark)
3. Fill in the form:
    - **Edition**: Azure DevOps Services or Azure DevOps Server.
    - **Name**: shown on this page, on Connected features and in the audit log.
    - **Address**: see Editions and addresses. The host of a repository address is what finds this connection.
    - **API address**: the same as the address.
    - **Server version (API version)**: Server only. Choose the release you run; it is stored and sent with every request. If the server does not know the version (HTTP 400), the test says so: pick an older one. Team Foundation Server 2018 and older are not offered.
    - **Authentication**: one of the three methods above.
    - For Microsoft Entra: **Directory (tenant) ID** and **Application (client) ID**, then **Client secret**, or **Private key and certificate (PEM)** for a certificate (the unencrypted RSA key and the certificate registered on the app, in one box).
    - For a token: **Personal access token**.
    - **Corporate CA (PEM)**: Server only. Most Azure DevOps Server installations use an internal CA or a self-signed certificate: paste it here, for this host only. Services does not use it. TLS verification cannot be turned off.
    - **Capabilities**: **SCM**, and **Issues: Azure Boards work items** if work items should be opened through this connection.
    - **Enabled**: a disabled connection keeps its credential and nothing is called through it.
4. Select **Save**.

Credentials are write-only. The secret, the certificate key and the token are never shown again, and the audit log records `***`. For a saved certificate the form shows its **SHA-1 thumbprint** and when it is valid until. When you edit a connection, leave the field empty to keep the stored credential, or tick **Clear the stored certificate** or **Clear the stored credential**. If you change the address, the credential must be typed again.

The form warns, without refusing, when a token for Services does not look like one (84 characters): check that the whole token was pasted.

## Testing the connection {#test-connection}

You can test before you save. **Test connection** turns on once the required fields are filled; until then the form lists what is missing. On edit, **Test without saving** checks your changes without saving them. Open the connection from **Integrations › Connections** and select **Test connection**. The list has a **Test** button too.

The **Test result** card lists the steps. The first one that fails ends the test.

- **Microsoft Entra token issued**, for a service principal.
- **Projects visible** (`GET /_apis/projects`).
- **Repositories visible** (`GET /_apis/git/repositories`).

Below the steps the card shows **Answer**, **Token**, **Token scopes**, one line per feature (available, missing, not confirmed or turned off) and warnings. Azure DevOps does not report a personal access token's scopes, so a missing one shows up as a 401 or 403 in the step that needs it. For a service principal the card says the access level and group membership decide what it can do.

The chip names a failure as it does for GitLab: **Credential rejected**, **Access denied**, **Not found: check the API address**, **Rate limited**, **No answer**, **Refused** or **Address refused**.

## Azure Boards issues {#issue-tracking}

With **Issues: Azure Boards work items** ticked, projects can be bound to this connection in the **Issue tracker target** section of Project Settings, and their work items are opened through it. A project owner who is not `admin` or `sec_admin` does not type a target: they choose one an administrator approved ([Where an issue goes](issues-and-tracker-sync.md#issue-target-layers)). Work items are created without an assignee. On dev.azure.com this connection takes over new work items from the older Azure DevOps token setting, which keeps serving the work items opened before.

The dashboard reads the state of linked work items every 10 minutes. The connection's **Polling** card shows the last poll and has **Poll now**. A tracker never changes a finding: the state read from Azure DevOps is shown, and a person decides.

Inbound webhooks are off. They need two switches: `INTEGRATION_WEBHOOKS_ENABLED` (**Accept provider webhooks**, under **Integrations › Connected features**, `admin` only) and the **Webhooks** switch on the connection. Azure DevOps service hooks carry no signature: the delivery uses HTTP basic authentication over HTTPS, which is weaker, and polling is the recommended way to read Azure Boards.

## Requests and rate limits {#rate-limits}

The dashboard makes the requests of one connection one after another, at least 0.2 seconds apart. A `Retry-After` from Azure DevOps, or a 429, pauses requests to that connection until the time it gives, or for 60 seconds if it gives none. When Services reports few throughput units left, the background reads stop and resume on a later run. These values are fixed in the code, not settings.

## See also

- [Integrations overview](overview.md)
- [Issues and tracker sync](issues-and-tracker-sync.md)
