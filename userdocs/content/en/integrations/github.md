---
title: GitHub connection
type: how-to
audience: [admin]
verified: 0.9.9
updated: 2026-11-21
endpoints: [integration_connections.new_connection, integration_connections.list_connections, integration_connections.edit_connection]
settings: [INTEGRATION_WEBHOOKS_ENABLED]
enabled_by:
---

# GitHub connection

A GitHub connection lets the dashboard read github.com, GHE.com (Enterprise Cloud with data residency) or a GitHub Enterprise Server: repository discovery, refs, trees and files, dependency pull requests and, with **Issues** on, GitHub issues.

## Before you start

- You need the `admin` role. **Integrations › Connections** is shown only to `admin`.
- The address must be https. Private networks are allowed; loopback, link-local and cloud metadata addresses are refused, after DNS resolution too.
- You need to be able to create a GitHub App on the account or organization that owns the repositories, or a fine-grained personal access token.

## Authentication methods {#authentication-methods}

- **GitHub App** (recommended): short-lived installation tokens, narrowed to the repositories and permissions below. The App's private key stays in the dashboard.
- **Fine-grained personal access token**: tied to a person and it expires. Choose the account or organization that owns the repositories as resource owner, and give it only the repositories to scan.

A classic token (`ghp_…`) can be pasted in the same field. It is accepted with a warning, because its `repo` scope includes write access this connection does not need.

## Required permissions {#permissions}

| Feature | GitHub App and fine-grained token | Classic token | Without it |
|---|---|---|---|
| Repository discovery | Metadata: read | `repo` (`public_repo` covers public repositories only) | The repository list is empty or the request is refused. |
| Refs, trees and files | Contents: read | `repo` | No branch or tag SHA and no manifest detection; AI review cannot read files. |
| Dependency updates | Pull requests: read | `repo` | The Dependency updates page is empty. |
| Issues (Issues on) | Issues: read and write, Metadata: read | `repo` | Opening, commenting, closing and reopening issues is refused. |
| Issue read-back (Issues on) | Issues: read and write, Metadata: read | `repo` | Polling the issues back reports a partial result. |

With a fine-grained token, only the repositories chosen under "Only select repositories" are listed. With Issues on, setting labels and assignees needs push access to the repository. GitHub lists no permission for the assignee search; when it returns nothing, the assignee stays empty and the issue is still opened.

The connection form has a **What this token needs** card with the same list and a **Copy** box you can send to whoever creates the token.

## Creating the GitHub App {#creating-app}

1. In GitHub, open Settings › Developer settings › GitHub Apps › New GitHub App. Name it, point the homepage at anything, and turn Webhook › Active off.
2. Set the repository permissions listed above, and nothing else.
3. Create the App, then select Generate a private key. The `.pem` file downloads once; keep it and paste it into the private key field of the form.
4. Select Install App on the account or organization, with only the selected repositories. The installation page address ends in the Installation ID.
5. On a GitHub Enterprise Server the App is registered on your own instance; an App from github.com cannot be installed there.

## Adding the GitHub connection {#add-connection}

1. Open **Integrations › Connections**.
2. Select **Add connection**, then choose GitHub under **Provider**.

    ![The new connection form with GitHub selected](../img/integrations/github-form.png#only-light)
    ![The new connection form with GitHub selected](../img/integrations/github-form-dark.png#only-dark)
3. Fill in the form:
    - **Edition**: github.com, GHE.com (Enterprise Cloud, data residency) or GitHub Enterprise Server.
    - **Name**: shown on this page, on Connected features and in the audit log.
    - **Address**: https only. github.com is fixed. A GHE.com address is `https://<subdomain>.ghe.com`. The host of a repository address is what finds this connection.
    - **API address**: derived from the address for github.com and GHE.com. Optional for Enterprise Server: empty means `<address>/api/v3`.
    - **Authentication**: **GitHub App** or **Fine-grained personal access token**.
    - For a GitHub App, **App ID or Client ID** (the Client ID, `Iv23li…`, is recommended; the numeric App ID works too), **Installation ID** (the number at the end of the installation page address) and **Private key (PEM)**. The key must be an unencrypted RSA key.
    - For a token: **Personal access token**.
    - **Corporate CA (PEM)**: optional, for this host only. TLS verification cannot be turned off.
    - **Capabilities**: **SCM**, and **Issues** if GitHub issues should be opened through this connection. A new GitHub connection starts with Issues unticked.
    - **Enabled**: a disabled connection keeps its credential and nothing is called through it.
4. Select **Save**.

Credentials are write-only. The key and the token are never shown again, and the audit log records `***`. For a saved App key the form shows its size and its fingerprint, as GitHub lists it next to the App's keys. When you edit a connection, leave the field empty to keep the stored credential, or tick **Clear the stored private key** or **Clear the stored credential**. If you change the address, the credential must be typed again.

If GitHub was set up through the older settings, the list shows a legacy row with **Convert to a connection**. The credential is not copied: you enter it again on the connection. The old token stays listed under **Legacy settings** below the table until an administrator clears it there.

## Testing the connection {#test-connection}

You can test before you save. **Test connection** turns on once the required fields are filled; until then the form lists what is missing. On edit, **Test without saving** checks your changes without saving them. Open the connection from **Integrations › Connections** and select **Test connection**. The list has a **Test** button too.

The **Test result** card lists the steps. The first one that fails ends the test.

- With a GitHub App the steps are **App key accepted** (`GET /app`), **Installation token minted** (`POST /app/installations/<id>/access_tokens`) and **Repositories visible** (`GET /installation/repositories`).
- Token: **Token accepted** (`GET /user`) and **Repositories visible** (`GET /user/repos`).

After the steps the card shows **Answer** and what GitHub says about the credential: **Token**, **Signed in as**, **Token scopes** or **App permissions**, **Expires**, one line per feature (available, missing, not confirmed or turned off) and warnings. GitHub does not report a fine-grained token's permissions, so for that token the features read as not confirmed, and a missing permission shows up as a 403 or 404 in the step that needs it. A warning never fails the test.

The chip names a failure the same way as for GitLab: **Credential rejected**, **Access denied**, **Not found: check the API address**, **Rate limited**, **No answer**, **Refused** or **Address refused**. **Installation not found** means GitHub has no such installation for the Installation ID.

## Requests and rate limits {#rate-limits}

The dashboard makes the requests of one connection one after another, at least 0.1 seconds apart. When GitHub says a limit was hit, requests to that connection pause until the time GitHub gives, or for 60 seconds if it gives none. These values are fixed in the code, not settings.

## Issues, polling and webhooks {#polling-and-webhooks}

With **Issues** on, the dashboard reads the state of linked GitHub issues every 10 minutes. The connection's **Polling** card shows the last poll and has **Poll now**. A tracker never changes a finding: the state read from GitHub is shown, and a person decides.

Inbound webhooks are off. They need two switches: `INTEGRATION_WEBHOOKS_ENABLED` (**Accept provider webhooks**, under **Integrations › Connected features**, `admin` only) and the **Webhooks** switch on the connection. Until both are on, polling alone reads GitHub.

## See also

- [Integrations overview](overview.md)
- [Issues and tracker sync](issues-and-tracker-sync.md)
