---
title: Jira connection
type: how-to
audience: [admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [integration_connections.new_connection, integration_connections.list_connections, integration_connections.edit_connection]
settings: [INTEGRATION_WEBHOOKS_ENABLED]
enabled_by:
---

# Jira connection

A Jira connection lets the dashboard open Jira issues for findings, close and reopen them through the project's workflow, and read their state back. It serves Jira Cloud and Jira Data Center. A Jira connection carries issues only: it reads no repositories.

## Before you start

- You need the `admin` role. The **Integrations** entry is shown only to `admin`.
- The address must be https. Private networks are allowed; loopback, link-local and cloud metadata addresses are refused, after DNS resolution too.
- Create a Jira user for the dashboard and add it to every project that will take findings. The connection acts as that user and sees what it sees.

## The bot user {#bot-user}

The user needs these permissions in the projects that take findings: Browse projects, Create issues, Transition issues, Resolve issues (the resolution on closing), Edit issues (clearing the resolution on reopening), Assign issues, Add comments, Link issues (the link back to the finding) and, on Data Center, Schedule issues (the due date). A transition this user may not see is not offered by the API either.

A new issue is assigned to the project's Developer (the person the finding page shows) when exactly one assignable Jira user shows that e-mail address. Otherwise it stays unassigned.

## Editions and authentication {#editions-and-authentication}

- Jira Cloud (`<site>.atlassian.net`, or a custom domain): the account's e-mail and an API token, sent as `Authorization: Basic`. Create the token under Atlassian account settings › Security › API tokens.
- Jira Data Center: a personal access token of the bot user, sent as `Authorization: Bearer`. It is the only kind offered. Create it under Profile › Personal Access Tokens, with a name and an expiry. Jira 8.14 or later; a Jira Server uses the same API.

A Jira Cloud token with scopes, and every service account's token, is accepted only at Atlassian's API gateway. Choose **Scoped API token / service account** under **Token kind**: saving asks the site once for its cloud id (`<address>/_edge/tenant_info`, sent without a credential) and stores the gateway address. Links to issues keep the site address. Give such a token the scopes `read:jira-user`, `read:jira-work` and `write:jira-work`. For a service account, the e-mail is the service account's own.

### Jira Data Center versions {#version-policy}

The version is read from `serverInfo` on every test, before the token is sent.

| Jira | Result |
|---|---|
| Data Center below 8.14 | Refused: no personal access tokens before 8.14. |
| 8.14 to 10.2 | Warning: Atlassian support has ended or ends soon. The connection works. |
| 10.3 and later | OK. |
| Jira Cloud | OK. It has no version. |

## Adding the Jira connection {#add-connection}

1. Open **Integrations › Connections**.
2. Select **Add connection**, then choose Jira under **Provider**.

    ![The new connection form with Jira selected](../img/integrations/jira-form.png#only-light)
    ![The new connection form with Jira selected](../img/integrations/jira-form-dark.png#only-dark)
3. Fill in the form:
    - **Edition**: Jira Cloud or Jira Data Center.
    - **Name**: shown on this page, on Connected features and in the audit log.
    - **Address**: https only. For Data Center include the context path when Jira runs under one, exactly as Jira's own Base URL shows it, for example `https://jira.example.com/jira`. A typed `/rest/api/2` is removed. One connection per host.
    - **API address**: derived from the address, `<address>/rest/api/3` on Cloud and `<address>/rest/api/2` on Data Center, the context path kept.
    - **Authentication**: **E-mail and API token (Authorization: Basic)** on Cloud, **Personal access token (Authorization: Bearer)** on Data Center.
    - **E-mail**: Cloud only. The Atlassian account the API token belongs to. It is not a secret.
    - **Token kind**: Cloud only. **API token** works on the site address; **Scoped API token / service account** goes through the gateway.
    - **API token** or **Personal access token**: paste the token. It is write-only: never shown again, and the audit log records `***`.
    - **Corporate CA (PEM)**: Data Center only. Cloud does not use it. TLS verification cannot be turned off.
    - **Capabilities**: **Issues**, ticked on a new Jira connection. A Jira connection has no SCM box.
    - **Enabled**: a disabled connection keeps its credential and nothing is called through it.
4. Select **Save**.

When you edit a connection, leave the token field empty to keep the stored one, or tick **Clear the stored credential**. Switching between a scoped and an unscoped token asks for a new credential. If you change the address, the credential must be typed again.

## Testing the connection {#test-connection}

You can test before you save. **Test connection** turns on once the required fields are filled; until then the form lists what is missing. On edit, **Test without saving** checks your changes without saving them. Open the connection from **Integrations › Connections** and select **Test connection**. The list has a **Test** button too.

The **Test result** card lists the steps. The first one that fails ends the test.

- Cloud: **Credential accepted** (`GET /myself`) and **Site answered** (`GET /serverInfo`). With a scoped token it adds **Projects visible** and shows the cloud id.
- Data Center: **Site answered** (`GET /serverInfo`, without the token), **Credential accepted** (`GET /myself`) and **Projects visible**.

The card also shows **Answer** and the chip of a failure as for GitLab: **Credential rejected**, **Access denied**, **Not found: check the API address**, **Rate limited**, **No answer**, **Refused** or **Address refused**. If a scoped token's scopes do not allow a call, the step says so and names the missing scope when Atlassian's answer does. On Data Center, when `serverInfo` answers 404 or does not answer with Jira's API, a **Hint** says the address may need Jira's context path.

## Project key and workflow {#workflow-policies}

A connection is used by a project once the project is bound to it. Open Project Settings and the **Issue tracker target** section, choose the connection, enter the Jira project key, select **Validate** and then **Save target**. Administrators, the security team and the project's owners can do this. An owner who is not `admin` or `sec_admin` does not type a key: they choose a target an administrator approved ([Where an issue goes](issues-and-tracker-sync.md#issue-target-layers)). Validation lists the issue types, priorities and security levels that Jira project offers.

The **Workflow** block of the same section sets how findings close and reopen the project's issues:

- **Close** and **Reopen**: by default the first transition into the Done category, and into To Do else In Progress. Alternatively choose **This transition:** by name. The list is read from a reference issue.
- **Resolution, by close reason**: the resolution set when a finding closes the issue, by reason. A default follows the reason; a name the project does not have is skipped.
- **Other required fields**: values for fields a transition screen requires.
- **Walk through intermediate statuses when there is no direct transition**: off by default. When on, a close can take several transitions, forward only, at most three.
- **Check workflow** with an optional **Reference issue** reads that issue's transitions and screens and runs the settings on it without changing anything in Jira or in the dashboard.

A required field that nothing fills makes the close refused. The delivery stops at once instead of retrying, and the issue sweep holds that link for three hours before it tries again, so a corrected policy is picked up without requeueing.

## Polling, webhooks and rate limits {#polling-and-webhooks}

The dashboard reads the state of linked Jira issues every 10 minutes: on Cloud up to 100 issues in one request, on Data Center through a search by key. The connection's **Polling** card shows the last poll and has **Poll now**. A tracker never changes a finding: the state read from Jira is shown, and a person decides.

Inbound webhooks are off. They need two switches: `INTEGRATION_WEBHOOKS_ENABLED` (**Accept provider webhooks**, under **Integrations › Connected features**, `admin` only) and the **Webhooks** switch on the connection. Jira Data Center's webhook secret support has not been confirmed on a real installation, so a Data Center connection is read by polling only.

Writes to one Jira connection go out at most 60 a minute. A 429 is treated as rate limited and Jira's `Retry-After` is respected. These values are fixed in the code, not settings.

## See also

- [Integrations overview](overview.md)
- [Issues and tracker sync](issues-and-tracker-sync.md)
- [Bitbucket connection](bitbucket.md)
