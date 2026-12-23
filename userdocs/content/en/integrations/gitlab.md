---
title: GitLab connection
type: how-to
audience: [admin]
verified: 0.9.9
updated: 2026-11-21
endpoints: [integration_connections.new_connection, integration_connections.list_connections, integration_connections.edit_connection]
settings: [INTEGRATION_WEBHOOKS_ENABLED]
enabled_by:
---

# GitLab connection

A GitLab connection lets the dashboard read a GitLab host, gitlab.com or a self-managed instance: repository discovery, refs, trees and files, manual scan clones, dependency merge requests and, with **Issues** on, GitLab issues.

## Before you start

- You need the `admin` role. **Integrations › Connections** is shown only to `admin`.
- The address must be https. Private networks are allowed; loopback, link-local and cloud metadata addresses are refused, after DNS resolution too.
- Create the access token in GitLab first (below).

## Token types and minimal roles {#tokens-and-roles}

- A group access token (recommended): one token for a whole group. Its bot user is not a person.
- A project access token: covers one project.
- A personal access token: only for an account dedicated to the dashboard.

Create it in GitLab under Group › Settings › Access tokens, Project › Settings › Access tokens or your avatar › Edit profile › Access tokens. Give it a name and an expiry date.

### Required role {#required-role}

The role is Reporter, on the group or project the token belongs to. Developer is not needed. A Guest cannot read the code of a private project.

On a self-managed GitLab the account also lists internal projects without being a member. To open issues in a project, add the account to the project or its group as Reporter.

## Required token scopes {#token-scopes}

| Feature | Scope | Without it |
|---|---|---|
| Repository discovery | `read_api` | The repository list is empty or the request is refused. |
| Refs, trees and files | `read_api` | No branch or tag SHA and no manifest detection; AI review cannot read files. |
| Manual scan (clone) | `read_repository` | A manual scan fails at the clone. |
| Dependency updates | `read_api` | The Dependency updates page is empty. |
| Issues (Issues on) | `api` | Opening, commenting, closing and reopening issues is refused. |
| Issue read-back (Issues on) | `read_api` | Polling the issues back reports a partial result. |
| Assignee lookup by e-mail (Issues on) | `read_api` | The assignee stays empty; the issue is still opened. |

`api` also satisfies the `read_api` rows. With **Issues** off, `read_api` and `read_repository` are enough. With it on, use `api` and `read_repository`.

The assignee lookup matches the e-mail address exactly; upper and lower case do not matter. With an administrator's token GitLab compares the account e-mail; with any other token only an e-mail the user made public. When GitLab shows no e-mail in the results, a search that returns exactly one user is accepted; several results are not.

The connection form has a **What this token needs** card with the same list and a **Copy** box you can send to whoever creates the token. A token that carries scopes the connection does not need, such as `sudo`, `admin_mode` or `write_repository`, is accepted; the test shows a warning.

## Adding the GitLab connection {#add-connection}

1. Open **Integrations › Connections**.
2. Select **Add connection**. **Provider** starts on GitLab.

    ![The new connection form with GitLab selected](../img/integrations/gitlab-form.png#only-light)
    ![The new connection form with GitLab selected](../img/integrations/gitlab-form-dark.png#only-dark)
3. Fill in the form:
    - **Edition**: gitlab.com or Self-managed. For gitlab.com the dashboard uses `https://gitlab.com` whatever the address says; self-managed takes yours.
    - **Name**: shown on this page, on Connected features and in the audit log.
    - **Address**: https only. The host of a repository address is what finds this connection.
    - **API address**: optional. Empty means `<address>/api/v4`.
    - **Authentication**: **Personal, group or project access token (PRIVATE-TOKEN)**, or **OAuth or bearer token (Authorization: Bearer)**.
    - **Credential**: paste the token. It is write-only: never shown again, and the audit log records `***`.
    - **Corporate CA (PEM)**: optional, for this host only. Paste the certificate authority of a self-managed instance that uses an internal one. TLS verification cannot be turned off.
    - **Capabilities**: **SCM: discovery, refs, trees, files, scans, dependency merge requests** and **Issues**. Both start ticked on a new GitLab connection.
    - **Enabled**: a disabled connection keeps its credential and nothing is called through it.
4. Select **Save**.

There is one connection per host. After saving, find repositories under **Inventory › Repository discovery**.

When you edit a connection, leave **Credential** empty to keep the stored one, or tick **Clear the stored credential**. If you change the address, the credential must be typed again.

## Testing the connection {#test-connection}

You can test before you save. **Test connection** turns on once the required fields are filled; until then the form lists what is missing. On edit, **Test without saving** checks your changes without saving them.

1. Open the connection from **Integrations › Connections** and select **Test connection**. The list has a **Test** button too.
2. The dashboard asks GitLab for one project the token is a member of and, where GitLab allows it, who the token signs in as and what scopes it has.

The **Test result** card shows the outcome and, when GitLab answered:

- **Answer**: the HTTP status and the time it took.
- **Member of**: how many projects the token is a member of. Discovery also lists internal and public projects, where the token can only read.
- **Token**, **Signed in as**, **Token scopes** and **Expires**. GitLab reports scopes from version 15.5 on; for an older GitLab or an OAuth token the card says the scopes were not reported.
- One line per feature of the connection: available, missing, not confirmed or turned off.
- Warnings: a token that expires within 14 days, scopes the connection does not need, or `api` while **Issues** is off. A warning never fails the test.

## Troubleshooting {#troubleshooting}

The chip on the test result names what went wrong:

- **Credential rejected**: GitLab answered 401 and did not accept the token.
- **Access denied**: GitLab answered 403.
- **Not found: check the API address**: GitLab answered 404.
- **Rate limited**: GitLab answered 429. The card shows **Retry after**.
- **No answer**: the host did not answer, or answered with a server error.
- **Refused**: GitLab answered 400, 409 or 422, or answered 200 with something that is not its API, such as a login page. Check the address.
- **Address refused**: the address broke the rules under Before you start.

## Assignee and mentions {#assignee-and-mentions}

An issue the dashboard opens on GitLab is assigned to the project's **Developer**: the first user granted `developer` or `maintainer` on the project (the person the finding page shows as the technical contact; earliest grant first). The legacy technical contact field of an imported project is used only when Access has no such user. GitLab finds the person by the e-mail address of their dashboard account.

Right after the issue is created, the dashboard adds one comment that mentions the project's **Owner** and the other developers and maintainers, so they hear about the confidential issue:

```
Opened from the dashboard for this project's people.
Owner: @owner.username
Developers: @dev2.username, @dev3.username
```

A line with nobody on it is left out. Someone without an e-mail address on their account, or whom GitLab does not find by that address, is skipped. If no developer can be assigned, or the comment is refused, the issue is still opened. The comment is added on GitLab only, and for a product-level group of findings as well as for a single finding.

## Issues, polling and webhooks {#polling-and-webhooks}

With **Issues** on, the dashboard reads the state of linked GitLab issues every 10 minutes. The connection's **Polling** card shows the last poll and has **Poll now**. A tracker never changes a finding: the state read from GitLab is shown, and a person decides.

Inbound webhooks are off. They need two switches: `INTEGRATION_WEBHOOKS_ENABLED` (**Accept provider webhooks**, under **Integrations › Connected features**, `admin` only) and the **Webhooks** switch on the connection. Until both are on, polling alone reads GitLab.

A project that has no issue target of its own can use the GitLab project its repository address names, when this connection is saved here with **Issues** on and an administrator has turned on "Derive the issue target from the repository address" (Integrations › Connected features, Automatic issues). A target chosen on the project wins, and issues already opened stay where they are.

## See also

- [Integrations overview](overview.md)
- [Issues and tracker sync](issues-and-tracker-sync.md)
- [Getting scans in](../scans/getting-scans-in.md)
