# Connecting Bitbucket: Cloud or Data Center

Bitbucket connections are made on **Integrations › Connections** (`/config/integrations`, admins only). One connection
serves repository discovery (**Inventory › Repository discovery**), scan refs and trees, file content for AI review, the
clone a manual scan runs, the "Open in Bitbucket" link to the vulnerable line on a finding's page and the Renovate pull
requests on the **Dependency updates** page (INTG-08 parts A-D). What a scan does on Bitbucket is in
`docs/manual-scan-runner-runbook.md` ("Scans on Bitbucket"); the link and the pull requests are below.

**Bitbucket has no issue tracker in this application.** Bitbucket Cloud removed its issue tracker API on 2026-08-20 and
Bitbucket Data Center never had one. The **Issues** box on the form is greyed out. Issues for a project whose
repositories live in Bitbucket go through a **Jira** connection (Cloud or Data Center): connect Jira under
**Integrations › Connections** (`docs/jira-setup.md` has the long form: the bot account's permissions, the tokens of both
editions, the workflow policy and the rate limits), then bind each project in its settings (Project settings > Issue
tracker target).

## Which edition, which credential

| Edition | Address on the form | Credential kinds |
|---|---|---|
| Bitbucket Cloud | `https://bitbucket.org/<workspace>` | an **API token** (Atlassian account, with scopes), or an **access token** (workspace, project or repository) |
| Bitbucket Data Center | `https://<host>[:port][/<context path>]` | an **HTTP access token** (personal, project or repository) |

Every credential is sent the same way: `Authorization: Bearer <token>`. There is no Basic sign-in, no app password and
no OAuth consumer (an OAuth access token lives two hours and is longer than the 512 characters a stored credential may
have). The token is a write-only field: the page says whether one is stored, never what it is. The address must be
`https`. Private networks are allowed (a Data Center is usually inside one); loopback, link-local and cloud metadata
addresses are refused, after DNS resolution too. Redirects are not followed and TLS verification cannot be turned off.

## What each credential needs, by feature

The names are Bitbucket's own; each credential's section below says where to create it. Bitbucket has no issue tracker in
this application, so there are no issue rows.

| Feature | Cloud API token | Cloud access token | Data Center HTTP access token |
|---|---|---|---|
| Repository discovery | `read:repository:bitbucket`, and for the test `read:workspace:bitbucket` and `read:user:bitbucket`, `read:project:bitbucket` for project names | `repository` (a workspace or project token sees every repository under it, a repository token one) | `Project: Read` and `Repository: Read` |
| Refs, trees and files; manual scan (clone) | `read:repository:bitbucket` | `repository` | `Repository: Read` (never lower than the project's) |
| Dependency updates | `read:pullrequest:bitbucket` | `pullrequest` | `Repository: Read` |
| Webhook | a person registers it; the token is not used | the same | the same |

A scope that writes (`write:`, `admin:`, `delete:`; an access token's `:write`, `:admin`, `:delete`) is never needed:
the connection test warns about one.

## Bitbucket Cloud

### The address: one workspace per installation

The address is the **workspace**, as it appears in the address bar of any of its pages: `https://bitbucket.org/acme`
for `https://bitbucket.org/acme/payments/src/main/`. Use the workspace **slug**, not its `{uuid}`, not a repository
address and not the API address. The form lower-cases the slug and drops a trailing `/`.

An installation connects to **one** workspace. A second connection for `bitbucket.org` is refused with "A connection for
bitbucket.org already exists: an installation connects to one Bitbucket workspace". To change workspaces, edit the
connection (or delete it first). A repository address on an Environment must name this workspace
(`https://bitbucket.org/<workspace>/<repository>`, a browser page such as `/src/main/...` after it is ignored); another
workspace's address is refused before any request, so the token never goes to it.

The API address is fixed, `https://api.bitbucket.org/2.0`. It is derived and never stored, and a Cloud connection has no
CA field (Bitbucket's certificates are public).

### An API token (Atlassian account, with scopes)

An API token belongs to a **person's** Atlassian account and works with Bitbucket Cloud, Jira Cloud and Confluence Cloud.
Create it with scopes (Bitbucket requires scopes on a token used for the API or git).

1. Your profile (top right) > **Account settings** > **Security** > **Create and manage API tokens**
   (`https://id.atlassian.com/manage-profile/security/api-tokens`) > **Create API token with scopes**.
2. A name and an **expiry**: 1 to 365 days. Atlassian requires an expiry; pick the shortest you can maintain.
3. App: **Bitbucket**.
4. The scopes (all read; nothing with `write`, `admin` or `delete`):

   | Scope | Needed for | Without it |
   |---|---|---|
   | `read:repository:bitbucket` | repository discovery, scans (the clone), file content for AI review, refs and trees | no repository list, no branch SHA or manifest, a manual scan that fails at the clone |
   | `read:pullrequest:bitbucket` | dependency updates (the Renovate pull requests) | the Dependency updates page is empty |
   | `read:workspace:bitbucket` | the connection test's workspace step | the test fails at that step |
   | `read:user:bitbucket` | the connection test's "token accepted" step (`GET /2.0/user`) | the test fails at that step |
   | `read:project:bitbucket` | the project names and keys discovery shows (recommended; the live acceptance run checks whether Bitbucket needs it) | discovery shows no project names |

   The connection form shows the same list in its **What this token needs** card, with a Copy button.

5. **Create token** and copy it at once: it is shown only once. It starts with `ATATT`. Paste it into the connection form
   (*API token*), save, then **Test connection**.

Rotate before it expires: create a new token, paste it into the connection, save, run the test, then revoke the old one
under the same Security page. The token can only do what its owner can do, so a **dedicated Atlassian account** with
Read on the workspace's projects is better than a person's own account: the connection does not stop when a person
leaves.

### Access tokens (workspace, project or repository)

An access token belongs to the workspace, project or repository, not to a person. It cannot call `GET /2.0/user`, so the
test skips that step.

| Level | Where | Plan | What it sees |
|---|---|---|---|
| Repository | Repository settings (the `...` next to the repository name) > **Security** > **Access tokens** > **Create access token** | all plans, including Free | one repository: discovery lists one |
| Project | Project settings > **Access tokens** | **Premium** | the repositories of the project |
| Workspace | **Settings** (cog) > **Workspace settings** > **Security** > **Access tokens** | **Premium** | every repository and project of the workspace |

Scopes: **Repositories: Read** (`repository`) and **Pull requests: Read** (`pullrequest`); nothing that writes
(`repository:write`, `repository:admin`, …). Give it a name and an expiry
(optional; a workspace admin may require one). The token starts with `ATCTT`, cannot be viewed or edited afterwards, and
each level allows **25 tokens at most** (a limit Atlassian does not raise): create one token per integration, not one per
test.

A project or repository token cannot read its workspace; the test shows that step as a warning ("a project or repository
access token cannot read its workspace; not an error"). After a repository token's test the card adds "one repository:
repository discovery needs a workspace or project access token".

### App passwords: gone since 2026-07-28

Atlassian announced the end of app passwords in two steps. **2025-09-09:** Bitbucket Cloud no longer lets you create
them. **2026-07-28:** they stopped working altogether, after brownouts that began on 2026-06-09 (Atlassian's Bitbucket
Cloud changelog, notice of 2026-05-29). Their prefix is `ATBB`. This application never took an app password; one pasted
into the form is saved with a note ("This looks like a Bitbucket app password (ATBB...)") and the test then answers 401
with "App passwords stopped working on 2026-07-28".

To replace one used by another tool: create an **API token with scopes** (above) or a **repository access token**, and
change the tool to send it. REST calls take `Authorization: Bearer <token>` (Bitbucket added Bearer support for API tokens
on 2026-08-18, so a Basic header with the Atlassian e-mail is no longer needed). A `git` client takes the token as the
password with the user name `x-token-auth` (or `x-bitbucket-api-token-auth`; with an API token your Bitbucket user name
works too, and it is case-sensitive).

### The clone user name

A scan clone uses the user name **`x-token-auth`** and the token as the password, for every credential kind and both
editions: `https://bitbucket.org/<workspace>/<repository>.git`. A scan runner receives the token only as that clone
credential. A token that cannot read the repository (an API token without `read:repository:bitbucket`, a repository token
for another repository) fails at the clone.

### Rate limits

Atlassian limits each user or token by the hour, in a sliding window: **1 000 requests an hour for repository data**
(more for workspaces with 100 or more paid users using access tokens, up to 10 000), 5 000 raw file requests, 60 000 git
operations; an unauthenticated caller gets 60 an hour in all. Past the limit Bitbucket answers `429`. Some endpoints
send `X-RateLimit-Limit`, `X-RateLimit-Resource` and `X-RateLimit-NearLimit` (true when less than 20% remain); there is
no "remaining" header, and the test card shows what arrived ("1000 per hour for repository").

What the application does, fixed in the code and not settings:

- it sends a connection's requests **one at a time**, at least **0.1 s** apart;
- after `X-RateLimit-NearLimit: true` it stops the loops (discovery's remaining pages, a scan's tree pages, the
  dependency pull request walk) for **15 minutes**; a single interactive request still goes through. The discovery
  page then says the list stopped early;
- after a `429` it sends the connection no request for the `Retry-After` it was given, else **5 minutes**;
- discovery reads at most 50 pages of 100 repositories;
- the dependency pull request walk (every 10 minutes while Renovate tracking is on) makes at most **100 requests** a
  run, so it uses at most 600 of the hour's 1 000; in a workspace with more repositories the next run goes on where the
  last one stopped (see "Dependency updates" below).

In a workspace with many repositories and several integrations sharing one token, give the connection its own token
(an access token is not shared with a person's work): the budget is per token.

## Bitbucket Data Center

### The address and its context path

The address is the installation as a browser reaches it, **with its context path** when it has one. Bitbucket sets the
context path with `server.context-path` in `shared/bitbucket.properties` (for example `/bitbucket`): a server at
`https://git.example.com` then lives at `https://git.example.com/bitbucket`. Open any repository in the browser: the
address up to `/projects/` is the one to enter. A typed `/rest/...` or `/scm` tail is cut, with a note ("Saved as ...").
The API is `<address>/rest/api/latest`; the optional **API address** field is for a proxy that serves the API elsewhere.
One connection per host.

A repository address on an Environment must start with this connection's address (host and context path) and take one of
three shapes: `.../projects/<KEY>/repos/<slug>` (the web address discovery writes), `.../scm/<key>/<slug>.git` (the
clone address) or `.../users/<name>/repos/<slug>` (a personal repository). Project keys compare without case.

### Supported versions

The test reads the version from `GET /rest/api/latest/application-properties` **without** the token (it needs none),
before any token is sent.

| Data Center version | Result |
|---|---|
| below 8.0 | **refused**, nothing is sent: project and repository HTTP access tokens and the `BBDC-` prefix start with 8.0 |
| 8.0 up to (not including) 9.0 | **warning** "below 9.0: out of Atlassian support"; the connection works |
| 9.0 and later | no warning |

Atlassian's end-of-support dates (Atlassian Support End of Life Policy, read 2026-10-04): 9.0 on 2026-07-23, 9.1 on
2026-08-27, 9.2 on 2026-09-24, 9.3 on 2026-10-29, **9.4 LTS on 2026-12-03**, 9.5 on 2027-01-07, 9.6 on 2027-01-18, 10.0 on
2027-09-08, 10.1 on 2027-11-20, **10.2 LTS on 2028-03-03**, 10.3 on 2028-05-12 and 10.4 on 2028-07-21. The warning's
threshold is a code constant; it is revised against this table.

### An HTTP access token

Bitbucket Data Center takes three kinds: **personal** (your profile > **HTTP access tokens**), **project** (Project
settings > **HTTP access tokens**) and **repository** (Repository settings > **HTTP access tokens**). Project and
repository tokens need a Data Center licence. Their prefix is `BBDC-`.

- **Permissions:** project **Read** and repository **Read** ("pull and clone"). A token's repository permission must be as
  high as its project permission. Nothing with Write or Admin.
- **What it sees:** a personal token sees what its owner sees (use a **dedicated service user** with Read on the projects
  to scan); a project token the project's repositories; a repository token one repository.
- **Expiry:** optional, and an administrator may require one within limits. It **cannot be changed** afterwards: to
  rotate, create a new token, paste it into the connection, save, run the test, then delete the old one.
- **Sent as** `Authorization: Bearer <token>`; no user name is needed.

On the form: Provider *Bitbucket*, edition *Bitbucket Data Center*, a name, the address, *HTTP access token*, the token.

### The company CA

Most Data Center installations use an internal CA or a self-signed certificate. Paste it (PEM, one or more
certificates) into **Corporate CA (PEM)** on the connection: it is trusted for that host only. TLS verification cannot be
turned off; `REQUESTS_CA_BUNDLE` stays the way to trust a CA for every client in the pod. The scan runner Job receives the
connection's CA (see `docs/manual-scan-runner-runbook.md`, "Clone through a connection").

### The clone address

`<address>/scm/<key>/<slug>.git`, for example `https://git.example.com/bitbucket/scm/pay/ledger.git` (the key in lower
case, as Bitbucket shows it). The user name is `x-token-auth`: a project or repository token requires it with Basic, a
personal token accepts any name.

### Rate limits

Data Center limits each user with a token bucket (by default 60 requests of capacity, refilled 5 a second, for each
node; administrators can change or exempt it) and answers `429` when it is empty. The application sends at least
**0.25 s** apart (4 a second) and after a `429` waits the `Retry-After`, else **15 seconds**. The dependency pull
request walk makes at most **300 requests** a run.

## The link to the vulnerable line

A finding whose Environment address is one of a Bitbucket connection's repositories (the connection enabled, SCM on)
has an **Open in Bitbucket** link on its page, at the revision the scan recorded and on the line the scanner named.
It is built from the connection's address, without a request, so the page works when Bitbucket is down.

| Edition | Address |
|---|---|
| Cloud | `https://bitbucket.org/<workspace>/<repository>/src/<commit>/<path>#lines-<n>` |
| Data Center | `<address>/projects/<KEY>/repos/<slug>/browse/<path>?at=<commit>#<n>` (a personal repository: `users/<user>/repos/<slug>`) |

When the scan recorded no commit, the link opens the branch it named (Cloud: the branch as one encoded segment,
`release%2F1.2`; Data Center: `at=refs%2Fheads%2F<branch>`) and the page says the branch may have moved; with neither,
the default branch (Cloud `src/HEAD/...`, Data Center without `at`). A repository of another workspace or another
context path gets no link. An address with a user name in it (`https://<user>@bitbucket.org/...`) gets no link either:
write it without the user name.

## Dependency updates

With Renovate tracking on (Integrations › Connected features › Dependency updates, `RENOVATE_REFRESH_ENABLED`), the **Dependency updates** page
lists the open Renovate and Dependabot pull requests of every repository a Project's Environment names on a Bitbucket
connection, next to GitLab, GitHub and Azure DevOps, with the provider chip *Bitbucket*. The refresh asks each
repository:

- Cloud: `GET /2.0/repositories/<workspace>/<repository>/pullrequests?state=OPEN&pagelen=50&fields=...` (drafts
  included), and only the answer's own `next` on `api.bitbucket.org`;
- Data Center: `GET /rest/api/latest/projects/<KEY>/repos/<slug>/pull-requests?state=OPEN&limit=100&...` and
  `nextPageStart`;
- at most 3 pages per repository. It needs `read:pullrequest:bitbucket` (API token) or `pullrequest` Read (access
  token); a Data Center token with Read on the project reads them.

A pull request is listed when its source branch starts with `renovate/` or `dependabot/`, when its author's name has
`renovate` in it or is `Mend` (the Mend Renovate app), or when its title starts with `chore(deps):` or `fix(deps):`.
Bitbucket pull requests have no labels, so there is no label rule. Its link is built from the connection's address
(`.../pull-requests/<id>`), never taken from Bitbucket's answer. A reader whose access is limited to some Projects
(the findings workbench's scope) sees only the pull requests of those Projects' repositories.

A refresh stops early at its request budget (100 on Cloud, 300 on Data Center), after `X-RateLimit-NearLimit: true`
(15 minutes without a walk) or after a `429`; the page then says some lists may be older, and the next refresh goes on
from the repository where this one stopped. With no Bitbucket connection the refresh asks Bitbucket nothing.

## What the connection test checks

Save the connection, then **Test connection** (on the edit page). The card shows each step, its request and its answer.

Cloud, API token:

1. **Token accepted:** `GET /2.0/user` (shows the display name).
2. **Workspace visible:** `GET /2.0/workspaces/<workspace>`.
3. **Repositories visible:** `GET /2.0/repositories/<workspace>?pagelen=1` (the count when Bitbucket sends it).

Cloud, access token: the same without step 1; step 2 may be a warning for a project or repository token.

Data Center:

1. **Version read:** `GET /rest/api/latest/application-properties`, no credential sent (an installation that answers it
   only behind a login is asked again with the token, and the card says "sent with the token").
2. **Projects visible:** `GET /rest/api/latest/projects?limit=1`.
3. **Repositories visible:** `GET /rest/api/latest/repos?limit=1`.

**What the card reads about the token.** Under the steps the card shows *Token: Atlassian API token* (or *Bitbucket access
token*, *Bitbucket HTTP access token*), *Signed in as* where the step names the user, and each feature of the connection
as *available*, *missing*, *not confirmed*, *turned off* or *note* (a feature the test could not check is never shown
as available). Bitbucket has **no call that lists a token's scopes**, so for most of them the card says so ("Bitbucket does
not list a token's scopes; it names them only when it refuses a request"). What it can read:

- **Cloud, a refused request:** when Bitbucket answers a step with 403 and the body names scopes
  (`error.detail.granted` and `required`), the failed step says *the token's scopes do not allow this request*, with
  *missing:* the required scopes the token does not have and *granted:* the ones it has.
- **Cloud, the pull request probe:** after a passing test, one more request asks the first listed repository for its pull
  requests (`GET /2.0/repositories/<workspace>/<repository>/pullrequests?pagelen=1`; nothing is asked when no repository is
  listed). A `200` proves dependency updates *available*; a `403` marks them *missing* and, when the body names the
  scopes the token has, the card shows them as the token's scopes. Any other answer leaves it *not confirmed*.
- **Warnings:** a token that carries a scope that writes (`write:`, `admin:`, `delete:` for an API token; `:write`, `:admin`,
  `:delete` for an access token), whenever the scopes are known. A warning never fails the test.

What the test **cannot** tell: a Cloud token's scopes when nothing is refused; whether a token's permission is *Read* on
**Data Center**, which reports no permissions for an HTTP access token (the projects and repositories steps passed, so it
can read; the rest is *not confirmed*); and the expiry of any Bitbucket token (the card shows none). A missing scope
otherwise shows up as a 403 on the step that needs it, or at discovery or the clone.

## Network

| Reaches | When |
|---|---|
| `api.bitbucket.org` | Bitbucket Cloud: the connection test, discovery, scan refs and trees, files for AI review, the dependency pull requests (HTTPS, port 443) |
| `bitbucket.org` | Bitbucket Cloud: the scan runner's `git clone`; repository addresses are recognised by this host, nothing else is requested from it |
| the Data Center host (the address you typed) | Bitbucket Data Center: REST calls and clones; private addresses are allowed, `HTTPS_PROXY` applies unless the host is in `NO_PROXY` |

Not reached: `id.atlassian.com` (only your browser, when you create an API token), `media-api.atlassian.com` (Git LFS:
a Cloud LFS file answers a redirect that is never followed, so AI review does not read LFS files), and any address
Bitbucket puts in its answers (`links.html`, `links.clone`, a page's `next` on another host): they are never followed
with a token. `docs/deployment-network.md` lists the rows for a connected and an air-gapped installation: a Data Center
stays inside the network, Bitbucket Cloud is not available air-gapped. Connected features
(`/config/connected-features`) shows the connection's API address under *Bitbucket (SCM)*.

## Webhooks

Bitbucket has no issues in this application, so there is nothing to poll on a Bitbucket connection. An optional
webhook (*Repository: Push* on Cloud, the refs-changed event on Data Center, signed with `X-Hub-Signature`) can start
a scan when a branch or a tag moves; it is off by default and needs `MANUAL_SCAN_ENABLED`. `docs/tracker-sync.md`
describes the switches, the secret, the 20-scans-an-hour limit and the inbound network path.

## When the test fails

The card shows a fixed sentence and a **reference**. Bitbucket's own answer is in the application log under that
reference (tags `BITBUCKET_CONNECTION_TEST`, `BITBUCKET_DISCOVERY`; for scans and the dependency updates page
`BITBUCKET_REF`, `BITBUCKET_TREE`, `BITBUCKET_FILE`, `BITBUCKET_DEPENDENCY_PRS`), with every token shape masked; the card
never shows it.

| The card says | Check |
|---|---|
| Bitbucket rejected the credential. App passwords stopped working on 2026-07-28: create an API token or an access token | Cloud, 401. The token expired (an API token lasts at most a year), was revoked, was pasted incomplete, was created without scopes, or is an old app password (`ATBB`). Create a new one (above). |
| Bitbucket denied access: the token's scopes are not enough, or it cannot see this workspace | Cloud, 403. The API token lacks a scope of the table above (the failed step lists *missing:* and *granted:* scopes when Bitbucket names them); the token's owner is not in this workspace; an access token belongs to another workspace or repository. |
| Bitbucket found no workspace <name>: check the address | The workspace slug in `https://bitbucket.org/<workspace>`: from the address bar, not the `{uuid}`, not the display name. |
| Bitbucket answered with a redirect, not with its API: check the address | Cloud: a proxy or a wrong address answers instead of `api.bitbucket.org`. |
| Bitbucket answered HTTP ..., but not with its API: check the address | Cloud: something other than Bitbucket answers (a proxy page). Check the proxy and the egress rules. |
| Bitbucket asked for a pause: the rate limit is spent, or Bitbucket asked this connection to wait: no request is sent to it for N more seconds | The hourly budget (Cloud) or the token bucket (Data Center) is empty. Wait the time shown; see "Rate limits". |
| Bitbucket returned HTTP 5xx | Bitbucket's own trouble; test again later. |
| The request to Bitbucket failed (reference ...) | No answer: DNS, a firewall, a proxy, a timeout, or on Data Center a TLS error. Check the egress rule for `api.bitbucket.org`; on Data Center paste the company CA into *Corporate CA (PEM)*. The log under the reference names the reason. |
| Bitbucket Data Center rejected the token: it may have expired or been revoked, or it lacks Read on the project | 401. Create a new token (an expiry cannot be extended); check Read on the project and the repositories. |
| Bitbucket Data Center denied access: the token needs Read on the project and on its repositories | 403. Raise the repository permission to at least Read, and check it is as high as the project's. |
| Bitbucket Data Center answered 404: check the address and its context path | The context path (`/bitbucket`) is missing or wrong. |
| Bitbucket Data Center answered with a sign-in page: check the context path of the address and the token | A redirect to the login page: the context path is wrong, or the token is refused. |
| Bitbucket Data Center answered HTTP ..., but not with its API: check the address and its context path | A proxy, or another application, answers at this address. |
| Bitbucket Data Center X is older than 8.0: this connection needs 8.0 or later (project and repository HTTP access tokens). Upgrade it before connecting | Below the minimum; the token was not sent. |
| This is a Bitbucket Cloud address: choose Bitbucket Cloud | The edition is Data Center but the address is `bitbucket.org` or `api.bitbucket.org`. |
| A connection for bitbucket.org already exists: an installation connects to one Bitbucket workspace | Edit the existing connection, or delete it first. |
| A connection for <host> already exists: one Bitbucket Data Center installation per host | The same. |
| A Bitbucket Cloud address is https://bitbucket.org/<workspace>... | The workspace slug is missing, is a `{uuid}`, or the address is a repository or the API. |
| Bitbucket Cloud takes an API token or an access token: HTTP access tokens are Bitbucket Data Center's (and the reverse) | The credential kind does not belong to the edition. |
| This looks like a Bitbucket app password (ATBB...) | Note on save: create an API token or an access token. |
| This token does not start as Bitbucket tokens of this kind do (`ATATT`, `ATCTT`, `BBDC-`) | Note on save: check that the whole token was pasted, and that the kind matches. It is a note, not a refusal. |
| Bitbucket named a next page that is not on this connection's API: the list was not read further | Discovery refused an address Bitbucket put in a page: nothing was sent to it. Report the reference. |

## What not to share

Never paste a token (`ATATT...`, `ATCTT...`, `BBDC-...`) anywhere but this form: not in a chat, a ticket or a mail. The
workspace slug, project keys, repository names and the `account_id` are not secrets. When a trial is over, revoke the
tokens (Atlassian account's Security page; the repository's, project's or workspace's Access tokens page; Data Center's
HTTP access tokens) and delete the connection. Use the least access that works: a repository or project access token,
or an API token with only the `read:` scopes, never a token that can write.

## Sources (read 2026-10-04)

- Bitbucket Cloud, API request limits (1 000 to 10 000 repository requests an hour, raw file 5 000, git 60 000,
  unauthenticated 60, the three headers): <https://support.atlassian.com/bitbucket-cloud/docs/api-request-limits/>
- Bitbucket Cloud, Using API tokens (Bearer, Basic with the e-mail, git user names `x-bitbucket-api-token-auth` and
  `x-token-auth`, scopes required, `read:repository:bitbucket` to clone):
  <https://support.atlassian.com/bitbucket-cloud/docs/using-api-tokens/>
- Bitbucket Cloud, Create an API token (the steps and menu names):
  <https://support.atlassian.com/bitbucket-cloud/docs/create-an-api-token/>
- Atlassian account, Manage API tokens (expiry 1 to 365 days):
  <https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/>
- Bitbucket Cloud, Access tokens (three levels, project and workspace Premium, 25 per level) and the repository and
  workspace creation pages, and Using access tokens (`x-token-auth`, Bearer):
  <https://support.atlassian.com/bitbucket-cloud/docs/access-tokens/> ·
  <https://support.atlassian.com/bitbucket-cloud/docs/create-a-repository-access-token/> ·
  <https://support.atlassian.com/bitbucket-cloud/docs/create-a-workspace-access-token/> ·
  <https://support.atlassian.com/bitbucket-cloud/docs/using-access-tokens/>
- Bitbucket Cloud changelog (app passwords fully deprecated 2026-07-28 after brownouts from 2026-06-09, notice of
  2026-05-29; Bearer for API tokens, entry of 18 August 2026): <https://developer.atlassian.com/cloud/bitbucket/changelog/>
- Atlassian blog, app password deprecation (2025-09-09 no new app passwords):
  <https://www.atlassian.com/blog/bitbucket/bitbucket-cloud-transitions-to-api-tokens-enhancing-security-with-app-password-deprecation>
- Bitbucket Data Center, HTTP access tokens (personal, project, repository; Read, Write, Admin; Bearer, `x-token-auth`;
  expiry cannot be changed; licence): <https://confluence.atlassian.com/bitbucketserver/http-access-tokens-939515499.html>
- Bitbucket Data Center, Change Bitbucket's context path (`server.context-path`):
  <https://confluence.atlassian.com/bitbucketserver/change-bitbucket-s-context-path-776640153.html>
- Atlassian Support End of Life Policy (the dates above):
  <https://confluence.atlassian.com/support/atlassian-support-end-of-life-policy-201851003.html>
- Bitbucket Data Center, rate limiting (the token bucket's defaults), taken from the INTG-08 plan (read for the plan on
  2026-10-04): <https://confluence.atlassian.com/bitbucketserver/improving-instance-stability-with-rate-limiting-976171954.html>
