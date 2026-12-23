---
title: Integrations overview
type: how-to
audience: [admin]
verified: 0.9.9
updated: 2026-11-21
endpoints: [integration_connections.list_connections, integration_connections.new_connection, config.connected_features]
settings: [INTEGRATION_WEBHOOKS_ENABLED, MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED]
enabled_by:
---

# Integrations overview

Configure and manage connections to source code management platforms and issue trackers across your dashboard.

## Before you start {#before-you-start}

- You need an account with the `admin` application role to manage connections. `sec_admin` and `manager` accounts also open **Connected features** (the `manager` role only reads it, marked **Read only**).
- Prepare your platform web address and access token or credential.

## Connection concepts and providers {#connection-concepts-and-providers}

A connection registers an external instance with the dashboard by defining its provider, host address, authentication credential, and enabled capabilities:

- **Supported providers**: Connect instances of GitLab, GitHub, Azure DevOps, Bitbucket, and Jira.
- **Capabilities**: Connections support source code management (SCM) for repository discovery, branch tracking, and file retrieval during reviews, and issue tracking for synchronising issues with vulnerability findings.
    - GitLab: Supports SCM and issue tracking.
    - GitHub: Supports SCM; issue tracking is unticked by default when creating a connection.
    - Azure DevOps: Supports SCM; Azure Boards work item tracking is unticked by default.
    - Bitbucket: Supports SCM only; issue tracking is handled through Jira.
    - Jira: Dedicated issue tracking only; does not provide SCM capabilities.
- **Host routing**: The dashboard matches repository web addresses to connections by host name. One connection per host (enabled or disabled).
- **Write-only credentials**: Stored tokens and secrets are write-only. Once saved, secrets are never displayed back in the interface, and audit logs mask secret values with `***`.
- **Address validation**: All instance addresses must use secure HTTPS (`https://`). Private (RFC 1918) networks are allowed. Local host names, loopback ranges, cloud metadata addresses (`169.254.169.254` or `metadata.google.internal`), and reserved network destinations are blocked.

## Adding a connection {#add}

Register a new external platform instance:

![The new connection form](../img/integrations/connection-form.png#only-light)
![The new connection form](../img/integrations/connection-form-dark.png#only-dark)

1. Open **Integrations › Connections** from the sidebar, then select **Add connection**.
2. Select your platform under **Provider**.
3. Choose the edition as the provider names it (Cloud, self-hosted, Data Center, Server) and enter the instance web address starting with `https://`. For cloud editions, API addresses are derived automatically.
4. Select the authentication method and enter your token, personal access token, or application credentials.
5. Set your capabilities. Check SCM features for repository access, and enable issue tracking if you intend to link tracker tickets to findings.
6. Select **Save** to store the connection in the database.
7. Select **Test connection** to run diagnostic verification checks. You can run it before you save: it turns on once the required fields are filled. The test confirms network connectivity, validates HTTPS certificates, and authenticates credentials with the provider API.

## Managing existing connections {#managing-existing-connections}

Maintain your integration landscape from the connections table:

![The list of integration connections, with the Legacy settings card below it](../img/integrations/connections-list.png#only-light)
![The list of integration connections, with the Legacy settings card below it](../img/integrations/connections-list-dark.png#only-dark)

- **Edit connections**: Open any connection from **Connections** to adjust options or update expired tokens. If updating a token, enter the new secret into the credential field.
- **Enable or disable**: Select **Disable** to stop all calls through a connection; its credential is kept. Select **Enable** to resume. Disabled connections skip scheduled polling and discovery runs.
- **Legacy settings bridge**: If your dashboard was configured with the older GitLab, GitHub, Jira or Azure DevOps address and credential settings, the table lists them as virtual connections whose credential shows **Set (environment, legacy setting)** (or **Set (database)** when the value was saved earlier on the Settings page). Select **Convert to a connection** to migrate to a database-backed connection. Saving a connection for that host replaces the legacy configuration.
- **Legacy settings card**: Under the table, **Legacy settings** lists every one of those settings that still has a value, where it comes from and what it is now (not replaced, replaced by a connection, or still used by older issues). A credential is never shown. Administrators select **Clear** to remove a value stored in the database; the change is audited and the credential itself is not recorded. A value the deployment sets in the environment has no button: remove the variable from the deployment. These settings can no longer be typed in anywhere in the dashboard; to use a new credential, create a connection.
- **Delete**: Select **Delete** on obsolete connections to remove stored credentials and settings.

## Connected features and outbound paths {#connected-features}

Audit external communications across the entire installation:

![The Connected features page](../img/integrations/connected-features.png#only-light)
![The Connected features page](../img/integrations/connected-features-dark.png#only-dark)

1. Open **Integrations › Connected features** from the navigation sidebar.
2. Review outbound pathways. The overview summarizes all network connections reaching outside the dashboard, displaying their operational status (**On**, **Off**, **Not configured**, or **When tested**) alongside direct links to the relevant configuration screens. The **Semgrep rules** row is **On** only when a scan would use a Semgrep Registry pack, which needs **Semgrep Registry rules** (`MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED`) to be on. The open rules Semgrep runs by default fetch nothing; see [Which Semgrep rules run](../scans/manual-scans.md#semgrep-rules).
    The **Where it goes** column names the hosts a path reaches. For **Semgrep rules** it lists `semgrep.dev (Semgrep Registry)` only when one of the rule sets a scan would use is hosted by Semgrep. The host of each rules URL on your own server follows it, in lower case, once each and sorted: for `https://rules.example.com/p.yml` the row shows `rules.example.com`. While a scan fetches nothing from the network (the bundled rules), the row keeps the Registry text, because it says what the switch would reach. When every rule set a scan would fetch is on your own server, the purpose text beside the row says that the host named is the installation's own rules host and that the Semgrep Registry is not contacted.
3. Review inbound webhooks. The **Inbound: provider webhooks** card shows whether webhooks are accepted. They are off until an administrator turns on `INTEGRATION_WEBHOOKS_ENABLED` (**Integrations › Connected features › Inbound webhooks**) and a connection's own **Webhooks** switch; until then polling reads the trackers.
4. Review the issue target defaults. For `admin` and `sec_admin`, the page also carries the **Installation default issue target** card, the **Approved targets** card and, under **Automatic issues**, the switch that derives a project's issue target from its repository address. How the layers combine is in [Where an issue goes](issues-and-tracker-sync.md#issue-target-layers).

## What happens next {#what-happens-next}

- Link your projects to discovered repositories and trackers in project settings.
- Review synchronization schedules on the issue tracking page.

## See also {#see-also}

- [Sign in and first look](../start/sign-in-and-first-look.md)
- [Products and projects](../projects/concepts.md)
