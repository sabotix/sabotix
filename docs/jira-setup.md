# Connecting Jira: Cloud or Data Center

Jira connections are made on **Integrations › Connections** (`/config/integrations`, admins only). A Jira connection serves
**issues** only: the dashboard opens an issue for a finding, reads it back, comments on it, closes it when the finding
closes and reopens it when the finding comes back. It does not serve repositories, scans or file content. Each project
that uses it is bound to one **Jira project key** in its own settings (**Project settings > Issue tracker target**; the
binding is where the issue type, the priorities, the security level and the workflow policy below are chosen).

Bitbucket has no issue tracker in this application, so a project whose repositories live in Bitbucket (Cloud or Data
Center) opens its issues through a Jira connection too: connect Jira here, then bind the project
(`docs/bitbucket-setup.md`). The issues opened before connections existed keep using the `JIRA_URL`, `JIRA_EMAIL` and
`JIRA_API_TOKEN` settings (listed under Integrations › Connections › Legacy settings) until a connection for the same host takes over; those always
speak Jira Cloud's API (REST v3).

An installation holds **one connection per Jira host**. A second Jira under another context path on the same host
cannot be connected separately.

## Which edition, which credential

| Edition | Address on the form | Credential | Sent as |
|---|---|---|---|
| Jira Cloud, API token | `https://<site>.atlassian.net` (or your custom domain) | the **e-mail** of the account and an **API token** | `Authorization: Basic base64(e-mail:token)` to the site, `<address>/rest/api/3` |
| Jira Cloud, scoped API token or service account | the same site address | the account's (or the service account's) e-mail and the token | the same Basic header, to `https://api.atlassian.com/ex/jira/<cloudId>/rest/api/3` |
| Jira Data Center | `https://<host>[:port][/<context path>]` | a **personal access token** (Jira 8.14 or later) | `Authorization: Bearer <token>`, `<address>/rest/api/2` |

The credential is a write-only field: the page says whether one is stored, never what it is. The address must be
`https`. Private networks are allowed (a Data Center is usually inside one); loopback, link-local and cloud metadata
addresses are refused, after DNS resolution too. Redirects are not followed and TLS verification cannot be turned off.
Addresses Jira puts in its answers (`self` links, pagination) are never followed with the credential. A password is
never accepted: Atlassian deprecated password authentication on Jira Cloud, and a Data Center connection takes a token
only.

## The bot account

Make a Jira user for the dashboard (a **dedicated** one, so the connection does not stop when a person leaves) and add it
to every project that will take findings, through the project's permission scheme. Issues are opened, commented on,
closed and reopened **as that user**; its permissions decide what works.

| Project permission (Data Center name; Cloud now says "work items" and "spaces") | What the dashboard needs it for |
|---|---|
| **Browse projects** | every read: the project, its statuses, the issue's status, the marker search |
| **Create issues** | opening an issue, and reading which issue types the project offers and their create fields (createmeta needs it) |
| **Transition issues** | closing and reopening. Without it Jira lists **no transitions at all**, which looks like "no way to close" |
| **Resolve issues** | the `resolution` a close sets (Atlassian: update the Resolution field). Data Center: Resolve requires Transition |
| **Edit issues** | clearing a resolution a reopen left behind, and the labels and fields of an update |
| **Assign issues** | the assignee, when a finding's technical contact matches a Jira user by e-mail (the user search needs Assign issues or the global *Browse users and groups*) |
| **Add comments** | the comments the dashboard posts when a finding changes |
| **Link issues** | the link back to the finding on the issue's page (Jira's remote link). Without it the issue still opens, without the link |
| **Schedule issues** (Data Center) | the due date, where one is set: Edit issues alone does not cover it |
| **Close work items** (Cloud only) | Cloud lists a separate permission for setting the Resolution to a closed state; grant it with Transition and Resolve |
| **Assignable user** | not the bot's: the person being assigned needs it |

A permission the bot lacks does not show up as "permission denied" on the transitions list: Jira simply answers an empty
list. The close then fails with "Jira listed no transition at all, so the account may lack the Transition issues
permission". Setting a **reference issue** (below) makes the binding's **Check workflow** say so before the first
finding closes.

If the project uses **issue-level security**, the bot also needs to see the issues it opens.

## Jira Cloud

### The address

The address is the site as a browser reaches it, `https://<site>.atlassian.net`, or a custom domain Atlassian serves the
site on (the form notes, and accepts, an address that is not `atlassian.net`). A typed `/rest/api/...` tail is cut with
a note. The API address is derived, `<address>/rest/api/3`, and never typed.

### An API token (works on the site address)

1. The bot's Atlassian account > **Account settings** > **Security** > **Create and manage API tokens**
   (`https://id.atlassian.com/manage-profile/security/api-tokens`) > **Create API token**.
2. A name and an **expiry**: 1 to 365 days (Atlassian's default is one year). Pick the shortest you can maintain.
3. Copy it at once; it is shown once. On the connection form choose **Jira Cloud**, **API token**, enter the account's
   **e-mail** and paste the token, save, then **Test connection**.

An unscoped API token can do whatever its account can do. Rotate before it expires: create a new token, paste it into
the connection, save, run the test, then revoke the old one.

### A scoped API token or a service account (`api.atlassian.com`)

A **token with scopes**, and every **service account's** token, is accepted only at Atlassian's API gateway, never at the
site address. Choose **Scoped API token / service account** on the form. Saving then asks the site once for its **cloud
id** (`GET https://<site>.atlassian.net/_edge/tenant_info`, no credential, answered `{"cloudId": "..."}`), stores the
gateway address `https://api.atlassian.com/ex/jira/<cloudId>/rest/api/3` as the connection's API address, and the test
card shows the cloud id. Issue links on pages still point at the site. If the lookup fails (404, a redirect, no answer,
no id) the connection is **not saved**: a scoped connection without the gateway address could not work.

**A scoped API token.** At `id.atlassian.com` > Security > API tokens > **Create API token with scopes**: a name, an
expiry (1 to 365 days), the app **Jira**, and these classic scopes (the form's test card names the ones a call lacks):

| Scope | Needed for |
|---|---|
| `read:jira-user` | the connection test's `GET /myself` and the assignee search |
| `read:jira-work` | projects, issue types and their fields, statuses, transitions, issue reads, the marker search |
| `write:jira-work` | creating issues, transitioning, commenting, the remote link |

Atlassian's own scope page describes these three for OAuth apps; it does not say which names the API-token form shows,
and Atlassian also offers granular scopes that cover the same calls (`read:issue:jira` and the like). Granular scopes
work as long as they cover what is in the table. When a call fails for a scope, the card says "the token's scopes do not
allow ...", names the scope when Atlassian's answer does, and otherwise lists the three above. A token is still limited
by what its account may do in each project (the bot account's permissions above).

**A service account.** Atlassian Administration > **Directory** > **Service accounts** > the account > **Create
credentials** > **API token** (1 to 365 days). A service account cannot sign in to the Atlassian UI; Atlassian gives each
organization five for free, more with Atlassian Guard. It must be given **project roles** in the Jira projects like any
user (the permissions above come from the project's permission scheme). Atlassian accepts Bearer or Basic for it; this
connection sends **Basic**, with the service account's e-mail (for example `bot@serviceaccount.atlassian.com`) as the
user name, so the form's *E-mail* field takes that address.

Scoped connections reach `api.atlassian.com`, which an air-gapped installation does not: see "Network".

## Jira Data Center

### The address and its context path

The address is the installation as a browser reaches it, **with its context path** when it has one. The context path is
set in Jira's `conf/server.xml` (`<Context path="/jira" ...>`) and Jira's **Base URL** (Administration > System >
General configuration) includes it: a server at `https://jira.example.com` with that setting lives at
`https://jira.example.com/jira`. Enter the Base URL as it is. A typed `/rest/api/...` tail is cut with a note. The API is
`<address>/rest/api/2`, the context path kept: `https://jira.example.com/jira/rest/api/2`.

A repository-style address is not needed; issue links are `<address>/browse/<KEY-1>`.

### Supported versions

The test reads `GET <address>/rest/api/2/serverInfo` **without the token** (Jira answers it to anyone) before any token
is sent, and shows `deploymentType` and the version. The thresholds are two code constants
(`JIRA_DC_MIN_VERSION`, `JIRA_DC_WARN_BELOW` in `services/issue_tracker/jira.py`):

| Jira Data Center version | Result |
|---|---|
| below **8.14** | **refused**, nothing is sent with the token: personal access tokens start with 8.14 |
| 8.14 up to (not including) **10.3** | **warning**: Atlassian support has ended or ends soon; the connection works |
| 10.3 and later | no warning |
| the address is a Jira Cloud site | refused: choose Jira Cloud |

A Jira **Server** installation is an older Data Center in the API's eyes (the same REST v2); Atlassian ended Server
support on 2024-02-15. Atlassian supports a release for two years after its initial feature or Long Term Support
release. From Atlassian's end-of-support table (read 2026-10-05): 9.17 on 2026-06-26, 10.0 on 2026-08-22, 10.1 on
2026-10-09, 10.2 on 2026-11-20, **10.3 LTS on 2026-12-05**, 10.4 on 2027-01-22, 10.5 on 2027-03-12, 10.6 on 2027-04-23,
10.7 on 2027-06-13, 11.0 on 2027-08-13, 11.1 on 2027-09-24, 11.2 on 2027-11-06 and **11.3 LTS on 2027-12-03**. The
warning threshold is revised against this table once a year. Data Center itself: no new customers after 2026-03-30,
existing customers can expand until 2028-03-30, **end of life 2029-03-28**.

The binding's **Validate** also shows the version ("Jira version: 10.3.4 (Data Center)") and the below-10.3 warning for
a Data Center connection. It never decides the validation: when the version cannot be read, the line is left out.

### A personal access token

Jira Data Center 8.14 and later: the bot's profile (avatar) > **Profile** > **Personal access tokens** > **Create
token**, a name and, **optionally, a number of days** after which it expires. Set one: a token without expiry is allowed
unless an administrator forbids it (`atlassian.pats.eternal.tokens.enabled`). The system limits are 365 days at most by
default (`atlassian.pats.max.tokens.expiry.days`), 10 tokens per user (`atlassian.pats.max.tokens.per.user`), and Jira
warns the owner by e-mail 5 days before expiry (`atlassian.pats.expiry.warning.days`).

A PAT **matches its owner's permissions**: use the dedicated bot user above. The token is sent as
`Authorization: Bearer <token>`; no user name is needed and the form has no e-mail field for Data Center. To rotate,
create a new token, paste it into the connection, save, run the test, then **Revoke** the old one on the same page.

On the form: **Jira Data Center**, a name, the address with its context path, the token, save, **Test connection**.

### The company CA

Most Data Center installations use an internal CA or a self-signed certificate. Paste it (PEM, one or more certificates)
into **Corporate CA (PEM)** on the connection: it is trusted for that host only. TLS verification cannot be turned off;
`REQUESTS_CA_BUNDLE` stays the way to trust a CA for every client in the pod.

## The workflow policy and the reference issue

Jira workflows differ from site to site, so closing an issue is more than one request. The dashboard reads the issue's
**status category** first (`new` To Do, `indeterminate` In Progress, `done` Done: the same four keys on both editions),
leaves an issue that is already in the target category alone, and otherwise reads the transitions the bot may take and
picks one. By default it takes the first transition into the **Done** category (preferring the names Done, Close, Closed,
Resolve, Resolved, Complete), fills the `resolution` from the close reason, and for a reopen takes the first transition
into To Do, else In Progress (preferring Reopen, Reopened, To Do, Backlog, Open). Where the default does not fit, the
binding's **Workflow** block (Project settings > Issue tracker target; admins, security admins and the project's owners
may change it) holds the **policy**:

- **Close** and **Reopen**: the status category (default) or a chosen transition, by id or name. A chosen transition that
  the issue does not have falls back to the category rule and the link says so.
- **Resolution by close reason** (mitigated, false positive, duplicate, out of scope, risk accepted, inactive): defaults
  cover Jira Cloud's names (Done, Won't Do, Duplicate, Cannot Reproduce) and Data Center's (Fixed, Won't Fix, Duplicate,
  Incomplete, Cannot Reproduce); a name the project does not have is skipped for the next. Only rows that differ from the
  default are stored.
- **Other required fields** of the close or reopen screen (text, number, option, list and user fields; chosen from the
  values Jira lists where it lists them). A required field nothing fills is refused with its name; that failure is final
  at the first attempt, not retried for hours.
- **Walk through intermediate statuses** (off by default): at most 3 forward steps, never back to To Do, every step in
  the audit trail. If Done is not reached the issue stays where the walk stopped, and the link says so.
- **Reference issue** (optional): an issue key in that project, such as `SEC-1234`. **Check workflow** (and Validate)
  reads its transitions and the screens' fields and runs the policy on them **without changing anything in Jira**: the
  card shows the close and reopen paths, the resolutions, what is filled and what is missing, and warns when a
  workflow condition hides a transition from the bot or no transition is listed at all (the permission case above). A
  reference issue in the Done category shows the reopen path, one that is open shows the close path. Without one, only
  the project's statuses are read and the path is checked when the first issue closes.

**Cloud and Data Center differ in one diagnostic.** Jira Cloud can list the transitions a workflow condition hides
(`includeUnavailableTransitions`), so a refused close can say "a workflow condition hides it from this account". Data
Center has no such parameter: its sentence says "a workflow condition may hide it". Transition ids belong to one
project's workflow: with another project key or another connection the policy is kept, and the page warns to check again.

## Rate limits

**Jira Cloud.** Atlassian runs three systems at once (its rate-limiting page, read 2026-10-05): an hourly points quota
(for apps; Atlassian says API-token traffic is not affected by it), a per-second **burst** limit per endpoint and tenant
(steady state: 100 requests a second for GET and POST, 50 for PUT and DELETE), and a **per-issue write** limit (20
writes in 2 seconds, 100 in 30 seconds). Past any of them Jira answers `429` with `Retry-After` and `RateLimit-Reason`
(`jira-burst-based`, `jira-per-issue-on-write`, `jira-quota-global-based`, `jira-quota-tenant-based`).

**Jira Data Center.** Rate limiting is off until an administrator turns it on (**Administration > System > Rate
limiting**: *Allow unlimited requests*, *Block all requests* or *Limit requests*, with a number of requests allowed per
interval, a maximum that can accumulate and per-user *Exemptions*). It is a **token bucket per user**, for external REST
calls only; Jira's own UI traffic is not limited. Past it Jira answers `429` with `X-RateLimit-Limit`,
`X-RateLimit-Remaining`, `X-RateLimit-Interval-Seconds`, `X-RateLimit-FillRate` and `retry-after` (seconds until tokens
come back; 0 while some remain). Atlassian's pages list Basic authentication, OAuth and the session cookie as what is
limited and do not mention personal access tokens; treat a PAT as limited and read the headers. The admin chooses the
bucket, so a narrow default can stop a bot: ask the Jira administrator for an **exemption or a larger bucket for the bot
user**. The test card shows the bucket when Jira sends it; the application log carries it with every `429`.

What the application does, fixed in the code and not settings:

- it sends a connection's writes **one at a time**, at most **60 a minute** per connection, both editions;
- a `429` is not repeated at once: the failure is classed *rate limited* and carries Jira's `Retry-After`; the delivery
  run then stops sending that connection work and tries it again after that time (the **Test connection** button is the
  one path that retries, for at most 10 seconds in all);
- a person's own click (the issue form, the target's Validate and Check workflow) is not paced.

## What the connection test checks

Save the connection, then **Test connection** on its edit page. The card shows each step, its request and its answer.

Jira Cloud:

1. **Credential accepted:** `GET /myself` (the display name and account type).
2. **Site answered:** `GET /serverInfo` (`deploymentType`; a Data Center or Server answer is refused: choose Jira Data Center).
3. For a **scoped token or service account**, **Projects visible:** `GET /project/search?maxResults=1`, which needs
   `read:jira-work`; the card also shows the cloud id and, on success, "Token scopes allow the calls of this test".

Jira Data Center:

1. **Site answered:** `GET /serverInfo`, no credential sent (an installation that answers it only behind a login is asked
   again with the token, and the card says "sent with the token"); the version rules above.
2. **Credential accepted:** `GET /myself` (`name`, display name). A 401 adds "the token may have expired".
3. **Projects visible:** `GET /project?maxResults=1`: the bot can browse at least one project.

The test cannot measure a project permission (it needs an issue). The binding's **Validate** reads the project, its issue
types and create fields, its statuses and, with a reference issue, the workflow; the first issue that closes is the
final proof.

## Network

| Reaches | When |
|---|---|
| `<site>.atlassian.net` (or your Cloud custom domain), path `/rest/api/3` | Jira Cloud with an API token: every call |
| `<site>.atlassian.net`, once, `/_edge/tenant_info` | a scoped token or service account: when the connection is saved, for its cloud id (no credential) |
| `api.atlassian.com`, path `/ex/jira/<cloudId>/rest/api/3` | a scoped token or service account: every call |
| the Data Center host (the address you typed), path `<context path>/rest/api/2` | Jira Data Center: every call; private addresses are allowed, `HTTPS_PROXY` applies unless the host is in `NO_PROXY` |

Not reached: `id.atlassian.com` (only your browser, when you create a token) and any address Jira puts in its answers.
`docs/deployment-network.md` lists the rows for a connected and an air-gapped installation: a Data Center stays inside
the network, Jira Cloud (and `api.atlassian.com`) is not available air-gapped. Connected features
(`/config/connected-features`) shows the connection's API address under *Jira*, and for a scoped connection both
`api.atlassian.com` and the site.

## When the test fails

The card shows a fixed sentence and a **reference**. Jira's own answer is in the application log under that reference
(tags such as `JIRA_CONNECTION_TEST`, `JIRA_PROJECT_READ`, `JIRA_ISSUE_CLOSE`), with every token shape masked; the card
never shows it.

| The card says | Check |
|---|---|
| Jira rejected the configured credential (reference ...) | 401. The token expired (Cloud: at most a year; Data Center: its expiry), was revoked, was pasted incomplete, or the Cloud e-mail is not the token's account. On a Data Center the card adds "the token may have expired". Create a new token (above). |
| Jira denied access ... | 403. The account is not in the project, lacks Browse projects, or on Cloud CAPTCHA was triggered by failed sign-ins (Atlassian: while it is active, REST sign-in is refused; the answer carries `X-Seraph-LoginReason: AUTHENTICATION_DENIED`): sign in to Jira in a browser as the bot to clear it. |
| The token's scopes do not allow ... : it lacks read:jira-work (or: the connection needs read:jira-user, read:jira-work, write:jira-work) | A scoped token or service account without the scope of the table above, or an account without the project role. |
| Jira answered, but not with its API: check the connection's address | Not Jira's REST answer: a proxy page, a wrong address, or (Data Center) a missing context path. |
| The address may need Jira's context path, as Jira's own Base URL shows it (for example https://host/jira) | Hint on a Data Center 404: use the Base URL from Administration > System > General configuration. |
| Jira X is older than 8.14: personal access tokens need Jira Data Center 8.14 or later. Upgrade it before connecting | The version is below the floor; the token was not sent. |
| This address is a Jira Cloud site: choose Jira Cloud | The edition is Data Center but `serverInfo` says Cloud. |
| This address is a Jira Data Center (or Jira Server), not a Jira Cloud site: choose Jira Data Center | The reverse. |
| This is a Jira Cloud site (*.atlassian.net): choose Jira Cloud | Saving a Data Center connection for an `atlassian.net` address. |
| Jira Cloud takes the account's e-mail and an API token: personal access tokens are Jira Data Center's (and the reverse) | The credential kind does not belong to the edition. |
| A connection for <host> already exists: one connection per host | Edit the existing connection, or delete it first. |
| Jira asked for a pause (HTTP 429) | The rate limit; see "Rate limits". The delivery run waits the `Retry-After`. |
| Jira offers this account no transition to close <KEY-1> from status X ... (none into the Done category) | The bot cannot see a transition into Done from that status: a workflow condition (Cloud says so when it can), a missing Transition issues permission ("Jira listed no transition at all"), or the workflow has no Done status. Use **Check workflow** with a reference issue. |
| The Jira transition 'Close' to close <KEY-1> requires Affected service, which nothing fills; set it in the issue tracker target settings | The workflow's screen requires a field the application cannot guess: set its value in **Other required fields**. Final at the first attempt. |
| Jira issue <KEY-1> stopped at In Review: no path into the Done category within 3 transitions | **Walk through intermediate statuses** reached its limit; the issue stays where it stopped. |
| The request to Jira failed (reference ...) | No answer: DNS, a firewall, a proxy, a timeout, or on Data Center a TLS error. Paste the company CA into *Corporate CA (PEM)*; check the egress rules (`api.atlassian.com` for scoped tokens). |

## Polling and webhooks

The issues of a connection are read every 10 minutes (Cloud: `bulkfetch`, 100 keys a request; Data Center: a `key in
(…)` search), within a budget of 300 requests an hour, and an issue closed or reopened by hand shows on the finding
page without changing the finding. An optional webhook (Jira settings > System > WebHooks, signed with
`X-Hub-Signature`) is available on **Jira Cloud** only: Atlassian's Data Center documentation describes no secret or
signature, so a Data Center connection cannot turn webhooks on until that is confirmed on a real installation.
`docs/tracker-sync.md` has the details.

## What not to share

Never paste a token (an API token starts with `ATATT`; a personal access token is a long random string) anywhere but this
form: not in a chat, a ticket or a mail. The site address, the cloud id, project keys, issue keys and user names are not
secrets. When a trial is over, revoke the token (Atlassian account's Security page; the service account's credentials;
Data Center's Personal access tokens page) and delete the connection. Use the least access that works: a dedicated bot,
in the projects it needs, with only the permissions above, and a scoped token with only the three scopes.

## Sources (read 2026-10-05)

- Jira Data Center, Using personal access tokens (8.14 and later, creation path, `Authorization: Bearer`, expiry and the
  four system properties, "match their current permission level"):
  <https://confluence.atlassian.com/enterprise/using-personal-access-tokens-1026032365.html>
- Jira Data Center, Adjusting your code for rate limiting (`429`, `X-RateLimit-Limit`, `-Remaining`,
  `-Interval-Seconds`, `-FillRate`, `retry-after`; authenticated REST calls):
  <https://confluence.atlassian.com/spaces/ADMINJIRASERVER/pages/987143384/Adjusting+your+code+for+rate+limiting>
- Jira Data Center, Improving instance stability with rate limiting (Administration > System > Rate limiting, the three
  settings, exemptions, external REST only, Basic auth, OAuth and the session cookie):
  <https://confluence.atlassian.com/adminjiraserver/improving-instance-stability-with-rate-limiting-983794911.html>
- Rate limiting coming to Jira Data Center 8.6 (announced 2019-11-19; the original `X-RateLimiting-*` names):
  <https://community.developer.atlassian.com/t/rate-limiting-coming-to-jira-data-center-8-6/33603>
- Jira Cloud, Rate limiting (points quota, burst limits, per-issue write limits, `Retry-After`, `RateLimit-Reason`,
  enforcement from 2026-03-02, API-token traffic not subject to the points quota):
  <https://developer.atlassian.com/cloud/jira/platform/rate-limiting/>
- Atlassian account, Manage API tokens (create with and without scopes, 1 to 365 days, one year default, the gateway
  `https://api.atlassian.com/ex/jira/{cloudId}` for scoped tokens, Basic with the site for unscoped):
  <https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/>
- Atlassian Administration, Manage API tokens for service accounts (Directory > Service accounts > Create credentials;
  Bearer or Basic; `api.atlassian.com` only; five free; no interactive sign-in; project roles):
  <https://support.atlassian.com/user-management/docs/manage-api-tokens-for-service-accounts/>
- Retrieve my Atlassian site's cloud ID (`/_edge/tenant_info`, `{"cloudId": ...}`; also in the admin.atlassian.com
  address after `/s/`): <https://support.atlassian.com/jira/kb/retrieve-my-atlassian-sites-cloud-id/>
- Jira Cloud, Basic auth for REST APIs (e-mail and API token, passwords deprecated, CAPTCHA and
  `X-Seraph-LoginReason`): <https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/>
- Jira platform scopes (descriptions of `read:jira-user`, `read:jira-work`, `write:jira-work`):
  <https://developer.atlassian.com/cloud/jira/platform/scopes-for-oauth-2-3LO-and-forge-apps/>
- Jira Cloud platform REST API v3 definition (the permissions each call requires: create issue, transition, createmeta,
  remote link, comment, assign, user search, statuses):
  <https://developer.atlassian.com/cloud/jira/platform/swagger-v3.v3.json>
- Jira Data Center, Managing project permissions (Browse Projects, Create, Edit, Assign, Resolve requires Transition,
  Transition, Add Comments, Schedule Issues): <https://confluence.atlassian.com/adminjiraserver/managing-project-permissions-938847145.html>
- Jira Cloud, Work item permissions in a space (Create, Edit, Assign, Resolve, Transition, Close work items):
  <https://support.atlassian.com/jira-cloud-administration/docs/work-item-permissions/>
- Workflow transition buttons are missing or "You don't have permission to transition this issue" (Data Center; the
  Transition issues permission and workflow conditions):
  <https://support.atlassian.com/jira/kb/workflow-transition-buttons-are-missing-or-the-error-you-dont-have-permission-to-transition-this-issue-is-displayed-in-jira-data-center/>
- Change the context path used to access Jira (`server.xml` `<Context path="/jira">`, the Base URL):
  <https://support.atlassian.com/jira/kb/change-the-context-path-used-to-access-jira-server/>
- Atlassian Support End of Life Policy (two years; the Jira Software dates above):
  <https://confluence.atlassian.com/support/atlassian-support-end-of-life-policy-201851003.html>
- Data Center end of life (2026-03-30, 2028-03-30, 2029-03-28):
  <https://www.atlassian.com/licensing/data-center-end-of-life>
- Jira Data Center REST API v2 reference 9.17.0 and the Jira Server end of support FAQ (2024-02-15), taken from the
  INTG-06 plan (read for the plan on 2026-10-04):
  <https://docs.atlassian.com/software/jira/docs/api/REST/9.17.0/> ·
  <https://www.atlassian.com/licensing/server-end-of-support>
