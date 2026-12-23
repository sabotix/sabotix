# Connecting Azure DevOps: Services or Server

Azure DevOps connections are made on **Integrations › Connections** (`/config/integrations`, admins only). One
connection serves Azure Repos (repository discovery, scan refs and trees, file content for AI review; the link to the
vulnerable line and the Renovate and Dependabot pull requests follow with INTG-07 part D) and, with **Issues** on, Azure Boards work items for the
projects bound to it (Project settings > Issue tracker target). The work items opened before keep using the
`AZURE_DEVOPS_TOKEN` setting until a connection with Issues on takes over (see "Boards", below).

An installation connects to **one** Azure DevOps Services organization, and to **one** collection per Azure DevOps
Server host. A second organization is refused with "A connection for dev.azure.com already exists".

## Which edition, which credential

| Edition | Address on the form | Credentials |
|---|---|---|
| Azure DevOps Services | `https://dev.azure.com/<organization>` | a Microsoft Entra service principal (client secret or certificate; recommended), or a personal access token (PAT) |
| Azure DevOps Server | the collection address, `https://<host>[:port]/<virtual directory>/<collection>`, for example `https://tfs.example.com/tfs/DefaultCollection` | a PAT only |

The form takes the old Services address `https://<organization>.visualstudio.com` too and saves it as
`https://dev.azure.com/<organization>` (it says so). Repository addresses in the old form
(`https://<organization>.visualstudio.com/[DefaultCollection/]<project>/_git/<repo>`) keep matching the connection; no
other organization's alias does. The address must be `https`. Private networks are allowed (a Server is usually inside
one); loopback, link-local and cloud metadata addresses are refused, after DNS resolution too. There is no separate API
address: requests go to `<address>/_apis/...`. Every request names its `api-version` (Services: `7.1`; Server: the one
chosen on the form).

Microsoft recommends Microsoft Entra authentication over PATs for applications: a service principal is not a person,
holds no long-lived secret the application cannot rotate, and its tokens live about an hour. A PAT is tied to the
person who created it, expires, and (for organizations backed by Microsoft Entra) goes inactive when its owner has not
signed in for 90 days. Use a PAT when the tenant has no Entra directory behind the organization, for a trial, or on
Server.

## A personal access token (Services and Server)

In Azure DevOps: your user settings (top right) > **Personal access tokens** > **New Token**.

- **Organization** (Server: the **collection**): the one organization the connection is for. Never "All accessible
  organizations": Microsoft retires global PATs on **1 December 2026**.
- **Expiration:** as short as you can maintain; the connection stops working the day it expires (the test then says
  the token "may have expired or been revoked"). Azure DevOps mails the owner before expiry. To rotate: create the new
  PAT, paste it into the connection, save, run **Test connection**, then revoke the old one.
- **Scopes:** pick **Custom defined**, not **Full access**. A PAT cannot grant more than its owner can do, so the
  owner needs the matching rights on the projects too.

| Scope on the token form | Scope name | Level | Needed for | Without it |
|---|---|---|---|---|
| Code | `vso.code` | **Read** | repository discovery, refs, trees, files, scans (clone), AI review, dependency pull requests | no branch SHA or manifest, a manual scan that fails at the clone, an empty Dependency updates page |
| Project and Team | `vso.project` | **Read** | the connection test and discovery read the project list | projects and repositories are not listed |
| Work Items | `vso.work_write` | **Read & write** | only with **Issues** on: create, comment on, close and reopen work items, and read them back | opening, commenting, closing and reopening work items is refused; polling reports a partial result |

Nothing else (no Code write, no Build, no Pipelines). The connection form shows the same list in its **What this token
needs** card, with a Copy button.

On the form: Provider *Azure DevOps*, the edition, a name, the address, *Personal access token*, and the token. The
form warns when the value does not look like a Services token (84 characters with `AZDO` at positions 76 to 80); it
does not refuse it, because an older Server's tokens differ. The application sends it as `Authorization: Basic` with an
empty user name.

## A Microsoft Entra service principal (Services only)

Needs an Azure DevOps organization that is **connected to a Microsoft Entra directory** (Organization settings >
Microsoft Entra). A free organization that is not connected cannot add a service principal: use a PAT there.

1. **Register the application.** Microsoft Entra admin center > **App registrations** > **New registration**. Name it
   (for example "Sabotix"), pick the account type, and leave **Redirect URI** empty. Note the **Application
   (client) ID** and the **Directory (tenant) ID** from the Overview page; neither is a secret.
2. **Create a credential** under **Certificates & secrets**:
   - **A certificate (preferred).** Upload the public certificate. On the form, paste **one PEM** holding the
     unencrypted RSA private key (`-----BEGIN PRIVATE KEY-----` or `BEGIN RSA PRIVATE KEY`) and the certificate
     (`-----BEGIN CERTIFICATE-----`), in either order. The form refuses a key that does not match the certificate, a
     key protected by a password, a non-RSA key and an expired certificate; after saving it shows the certificate's
     thumbprint (the one in Entra's *Thumbprint* column) and expiry date, never the key. The application signs a short
     client assertion with it; the key never leaves the application.
   - **A client secret.** *New client secret*, pick an expiry, and copy the **Value** at once (it is shown only when it
     is created). On the form it is a one-line, write-only field. Rotate it before it expires: the test says "Microsoft
     Entra rejected the client secret" afterwards.
3. **No API permissions.** Azure DevOps does not use Microsoft Entra application permissions to authorize an
   application. Do not add any.
4. **Add the service principal to the Azure DevOps organization.** Azure DevOps > **Organization settings** > **Users**
   > **Add users**:
   - enter the service principal's **display name** (the application's name). Microsoft's own warning: adding it by
     object ID needs the service principal's *Object ID* from **Enterprise applications**, not the one on *App
     registrations*; searching by name avoids the mix-up. Adding the application to an Entra group is not enough, it
     has to be added to Azure DevOps itself;
   - **Access level: Basic.** Stakeholder cannot read repositories. Azure DevOps bills a paid access level per organization, so the
     service principal may take a licence;
   - the projects it works in, and a group (below). Azure DevOps sends no invitation to an application identity.
5. **Give it the least it needs, on the projects only:**
   - **Scans, discovery, AI review, dependency pull requests:** the project's **Readers** group (Read on the
     repositories: clone, fetch, browse; pull requests are visible). Add it to only the projects to scan. An Entra
     access token cannot be narrowed to one repository: it carries everything the principal may read, so keep the list
     of projects short.
   - **Issues (Azure Boards):** in the projects work items are opened in, the **Contributors** group (it has *Edit work
     items in this node* and creates work items, by default). A custom group needs, on the area paths used, *View work
     items in this node* and *Edit work items in this node*. Closing and reopening move the work item to its type's own states.
   - Never Project Administrators or Project Collection Administrators.

A service principal has **no scopes**: its access level and its group membership decide what it can do.

| Feature | What the service principal needs |
|---|---|
| Repository discovery | access level **Basic** (Stakeholder cannot see repositories), and the **Readers** group in each project to scan |
| Refs, trees, files; manual scan (clone); dependency updates | the **Readers** group of the project |
| Issues (open, comment, close, reopen), only with Issues on | the **Contributors** group of the project ("Edit work items") |
| Issue read-back (polling), only with Issues on | the **Readers** group of the project |
| Service hooks | a person registers them; the token is not used |

On the form: Provider *Azure DevOps*, *Azure DevOps Services*, a name, the address, *Microsoft Entra service principal:
client secret* (or *certificate*), the **Directory (tenant) ID** (a GUID, or a domain such as `contoso.onmicrosoft.com`),
the **Application (client) ID** (a GUID) and the secret (or the PEM). Save.

Service principals have the same rate limits as users (about 200 consumption units in a sliding five minutes, below).
Managed identities and workload identity federation are not supported: the application is not assumed to run on Azure.
On an AKS cluster you can still use a certificate or a client secret.

## Azure DevOps Server

- **Address:** the collection, not the server: `https://tfs.example.com/tfs/DefaultCollection`. Open a
  repository in the browser: the address up to the project name is the collection address (with or without `/tfs`,
  as your installation was set up). One connection per host (one collection).
- **Server version (API version):** a select on the form, stored on the connection and sent with every request.

  | Select on the form | `api-version` |
  |---|---|
  | Azure DevOps Server 2022.1, 2022.2, 2025 | `7.1` |
  | Azure DevOps Server 2022 | `7.0` |
  | Azure DevOps Server 2020 | `6.0` |

  Team Foundation Server 2018 and older are not offered. If the server does not know the version chosen, the test says
  "This Azure DevOps Server does not know API version …: choose its server version on the connection". Pick the
  next older row. (Azure DevOps Server 2022 supports REST API 7.0 at most, Server 2020 supports 6.0 at most, per
  Microsoft's REST API versioning page.)
- **A PAT only.** Microsoft Entra and OAuth are Azure DevOps Services features. Create the PAT in the collection (user
  settings > Personal access tokens), with the scopes above. **IIS Basic Authentication on the Server must be off**:
  Microsoft: "IIS Basic Authentication prevents PAT authentication. Keep IIS Basic Authentication disabled." The
  server then accepts PATs through its own authentication.
- **No Windows-only servers.** A server that answers every request with `WWW-Authenticate: Negotiate` or `NTLM` and
  never offers `Basic` (Windows authentication, Kerberos) is refused: the application does not sign in as a Windows
  account. The test says "This server accepts Windows authentication only: a personal access token needs IIS Basic
  authentication off and personal access tokens on". Turn PATs on and keep IIS Basic off, and the test passes.
- **Company CA.** Most Servers use an internal CA or a self-signed certificate. Paste it (PEM, one or more
  certificates) into **Corporate CA (PEM)** on the connection: it is trusted for that host only. TLS verification cannot
  be turned off; `REQUESTS_CA_BUNDLE` stays the way to trust a CA for every client in the pod. Services has no such
  field: its certificates are public.
- **The scan runner** clones from the Server too: the runner Job receives the connection's CA (see
  `docs/manual-scan-runner-runbook.md`, "Clone through a connection").

## What the connection test checks

Save the connection, then **Test connection** (on the edit page). The card shows each step, its request and its answer:

1. **Microsoft Entra token issued** (Entra only): `POST login.microsoftonline.com/<tenant>/oauth2/v2.0/token` with the
   client secret (or the signed assertion); shows how many minutes the token lives. It is kept in memory only. A PAT
   skips this step.
2. **Projects visible:** `GET <address>/_apis/projects?$top=1`. Shows whether the credential sees none, one or more
   projects. Needs *Project and Team (Read)* for a PAT.
3. **Repositories visible:** `GET <address>/_apis/git/repositories`. Shows how many repositories (disabled ones are
   counted apart and not listed). A principal in the Readers group of a project sees that project's repositories.

After the steps, two more requests read what Azure DevOps says about the credential. They are information only: if one
fails, its rows are left out and the test stays green.

- **Who the credential is:** `GET <address>/_apis/connectionData` (on a Server with the connection's own `api-version`;
  once more as `<api-version>-preview` when Azure DevOps answers 400). The card shows *Token: Azure DevOps personal
  access token* or *Microsoft Entra service principal*, and *Signed in as* with the identity's display name.
- **Work Items readable** (only with **Issues** on): `GET <address>/_apis/wit/fields`, organization level; only its
  status code is read. A `200` proves that Work Items can be **read** (the read side of `vso.work_write`), so issue read-back is *available*; it
  does not prove the *write* scope, so the Issues row stays *not confirmed*. A `401` or `403` makes both rows *missing*.

The card then lists each feature as *available*, *missing*, *not confirmed*, *turned off* or *note*, as on every provider.

When Azure DevOps answers with rate-limit headers, the card shows them too (`X-RateLimit-Limit`, `-Remaining`,
`-Reset`).

**What the test cannot tell.** Azure DevOps has no call that returns a personal access token's scopes (the PAT
lifecycle API needs a Microsoft Entra user token), so for a PAT the card says **Azure DevOps does not report a personal
access token's scopes**: a missing scope shows as a `401` or `403` in the step that needs it, and every feature that
depends on a scope is *not confirmed*, never *available*. Repository discovery is proven by the project and repository
lists that answered. A PAT's **expiry** is not reported either, so the card shows no expiry and no expiry warning:
write the date down when you create the token. For a service principal the card says it has no scopes and that its
access level and group membership decide. Work Items **write** access shows up when a project is bound and its target is
validated (Project settings > Issue tracker target), which creates nothing (`validateOnly`).

## Scans

- **A PAT connection** works with today's runner image: the application hands the Job the PAT, sent as Basic with the
  user name `pat`.
- **An Entra connection** needs the runner image that understands `--auth-scheme bearer` (git 2.31 or later; the
  runner reads the bearer token from `GIT_CONFIG_COUNT` and friends, never from a command line or `.git/config`). Build,
  push and pin that image (`MANUAL_SCAN_AGENT_IMAGE` digest) **before the first scan through an Entra connection**; an
  older image refuses the flag and the Job's checkout fails at once. PAT scans do not need the new image. The Job's
  clone Secret holds the access token (valid at most about an hour) and nothing else: never the client secret, never
  the certificate's key. See `docs/manual-scan-runner-runbook.md`, "Scans on Azure DevOps".
- The Environment's repository address must be the connection's own organization (or collection) and
  `<project>/_git/<repo>` and nothing after it. An address of another organization is refused before any request.

## Boards (Issues)

Tick **Issues** on the connection (new connections start with it off). A project is bound under Project settings >
Issue tracker target (the Azure DevOps project name, a work item type, optionally area and iteration paths). On
`dev.azure.com`, a connection with Issues on replaces the `AZURE_DEVOPS_TOKEN` setting for new work items; the links
opened before keep using the setting. The credential needs the Work Items scope (PAT) or Contributors (service
principal), above. Work item bodies are HTML; the priority is set from the finding's severity (Critical 1, High 2,
Medium 3, Low and Info 4).

## Network

| Reaches | When |
|---|---|
| `dev.azure.com` (the connection's `https://dev.azure.com/<organization>`) | Azure DevOps Services: discovery, refs, files, work items, clones |
| `<organization>.visualstudio.com` | only if an Environment's repository address still uses it, to recognise the address; the application itself talks to `dev.azure.com` |
| `login.microsoftonline.com` | an Entra connection's token request (Services only; a PAT connection and Server never call it) |
| the Server host (the collection address) | Azure DevOps Server; private addresses are allowed, `HTTPS_PROXY` applies unless the host is in `NO_PROXY`, redirects are not followed |

The scan runner Job's clone goes to the same host. Addresses Azure DevOps puts in its answers (`url`, `webUrl`,
`remoteUrl`) are never followed with a credential. `docs/deployment-network.md` lists the rows for an air-gapped
installation (Server and a PAT stay inside the network; Entra is not available there) and for a connected one.
Connected features (`/config/connected-features`) shows the connection's address under *Azure DevOps (SCM)*, and
`login.microsoftonline.com` when a connection uses Entra.

## Reading work items back: polling and webhooks

With Issues on, the connection's linked work items are read every 10 minutes in batches of up to 200 (a budget of 120
requests an hour for the connection); a work item closed or reopened by hand shows on the finding page and the
project and report pages, and the finding does not change. An optional **service hook** can make that faster, but
Azure DevOps service hooks carry **no signature**: the delivery is authenticated with HTTP basic authentication (user
name `webhook`, the connection's secret as the password), over HTTPS only. It is off by default and polling is the
recommended way to read Azure Boards. `docs/tracker-sync.md` has the steps, the limits and the warning.

## Limits

Azure DevOps Services limits each identity to about 200 consumption units (TSTUs) in a sliding five-minute window; past
it, calls are delayed, then answered `429` (`TF400733`). A **Basic + Test Plans** access level raises that limit
(Microsoft's rate limits page). The application sends a connection's requests one at a time, at least 0.2 s apart,
obeys `Retry-After` (a successful answer's included), stops looping when fewer than 20 units remain, and after a `429`
pauses the connection (60 s when no time is named). These are fixed in the code, not settings. Server has no such
page: the pause rules above apply only when the headers come.

## When the test fails

The card shows a fixed sentence and a **reference**. Azure DevOps' own answer is in the application log under that
reference, with `ActivityId` and `X-TFS-Session` (not secrets; Microsoft support asks for them).

| The card says | Check |
|---|---|
| Microsoft Entra found no such application in the directory: check the application (client) ID and the tenant ID | The Application (client) ID and the Directory (tenant) ID come from the same Entra Overview page. The application lives in that tenant. |
| Microsoft Entra found no such directory: check the tenant ID | A typo in the tenant GUID or domain. |
| Microsoft Entra rejected the client secret: check it, and whether it has expired | Paste the secret's **Value**, not its *Secret ID*; check the expiry date under Certificates & secrets. |
| Microsoft Entra rejected the certificate assertion: check that this certificate is uploaded to the app registration, and this server's clock | The certificate on the form is the one uploaded to Entra (compare the thumbprint); the pod's clock is correct (the assertion lives 10 minutes). |
| The stored certificate cannot be used: paste the private key and the certificate again | The saved PEM no longer loads (for example the certificate expired). Paste a new one. |
| Microsoft Entra asked for a pause before the next token request | Entra throttled the token requests. Wait for the time shown and test again. |
| Azure DevOps did not accept the token: the service principal may not have been added to the organization (`TF401444`) | The service principal is in Organization settings > Users (by name), not only in an Entra group, in **this** organization. |
| Azure DevOps rejected the personal access token: it may have expired or been revoked | Create a new PAT (organization-scoped, not global; global PATs stop on 1 December 2026), check the owner can still sign in (90-day rule), and that the organization in the PAT is the one in the address. |
| Azure DevOps denied access: check the access level (Basic) and the project permissions | The principal's or PAT owner's access level is Basic or higher (Stakeholder cannot read repositories) and they are in the project (Readers). |
| Azure DevOps found no such organization or collection: check the address | The organization name in `https://dev.azure.com/<organization>`; on Server the collection segment (`/tfs/DefaultCollection` or `/DefaultCollection`). |
| Azure DevOps answered with a sign-in page: the credential was not accepted | The credential was not recognised. On Server: PATs on, IIS Basic Authentication off. For a PAT, check its organization and expiry. |
| This server accepts Windows authentication only: a personal access token needs IIS Basic authentication off and personal access tokens on | Server only; see "Azure DevOps Server", above. |
| This Azure DevOps Server does not know API version …: choose its server version on the connection | Pick the next older server version on the form. |
| Azure DevOps asked for a pause: the rate limit is spent | Wait; the sentence carries the pause time when known. |
| Azure DevOps answered HTTP …, but not with its API: check the address | The address answers, but not with Azure DevOps (a proxy page, another application). |
| A connection for dev.azure.com already exists: an installation connects to one Azure DevOps organization | Edit the existing connection, or delete it first. |
| a certificate or TLS error | Server: paste the company CA into *Corporate CA (PEM)*. |

## What not to share

Never paste the client secret, the certificate's private key, a PAT or an access token (`eyJ…`) anywhere but this
form: not in a chat, a ticket or a mail. The organization and project names, the tenant ID and the client ID are not
secrets. When you have finished a trial, revoke the PAT and delete the app registration.

## Sources (Microsoft Learn, read 2026-10-04)

- Use service principals and managed identities, updated 2026-09-21 (add to the organization, Basic access level, no
  Entra application permissions, name versus Object ID, `TF401444`):
  <https://learn.microsoft.com/en-us/azure/devops/integrate/get-started/authentication/service-principal-managed-identity>
- Use personal access tokens, updated 2026-09-21 (organization scope, global PATs retired 1 December 2026, the 90-day
  rule, PAT format, IIS Basic Authentication on Server):
  <https://learn.microsoft.com/en-us/azure/devops/organizations/accounts/use-personal-access-tokens-to-authenticate>
- Scopes (`vso.code`, `vso.project`, `vso.work_write`), updated 2026-05-07:
  <https://learn.microsoft.com/en-us/azure/devops/integrate/get-started/authentication/oauth#available-scopes>
- Git repository permissions (Readers read, Contributors contribute), updated 2026-08-13:
  <https://learn.microsoft.com/en-us/azure/devops/repos/git/set-git-repository-permissions>
- Work tracking permissions (area path *View/Edit work items in this node*; Contributors), updated 2026-09-21:
  <https://learn.microsoft.com/en-us/azure/devops/organizations/security/set-permissions-access-work-tracking>
- REST API versioning (Server 2022 up to 7.0, Server 2020 up to 6.0), updated 2026-07-23:
  <https://learn.microsoft.com/en-us/azure/devops/integrate/concepts/rest-api-versioning>
- Rate limits (TSTU, `Retry-After`, Basic + Test Plans), read for the INTG-07 plan on 2026-10-04 (page current as of
  2026-07-31): <https://learn.microsoft.com/en-us/azure/devops/integrate/concepts/rate-limits>
