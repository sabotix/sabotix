# Connecting GitLab: which token, which scopes, which role

GitLab connections are made on **Integrations › Connections** (`/config/integrations`, admins only). One connection per
GitLab instance and host: gitlab.com or a self-managed GitLab. A GitLab connection serves SCM (repository discovery, scan
refs and trees, file content for AI review, the clone of a manual scan, dependency updates) and, with **Issues** on,
GitLab issues for the projects bound to one of its repositories (Project settings > Issue tracker target). The
connection form carries the same list as this page, in a card called **What this token needs** with a Copy button; the
list comes from one table in the code (`services/integrations/scopes.py`), and so do the tables below.

## Address

| Edition | Address on the form | API address |
|---|---|---|
| gitlab.com | fixed: `https://gitlab.com` | `https://gitlab.com/api/v4` |
| Self-managed | `https://<host>[:port][/<relative URL root>]` | `<address>/api/v4`, or the address you type |

The address must be `https`. Private networks are allowed (a self-managed GitLab is usually inside one); loopback,
link-local and cloud metadata addresses are refused, after DNS resolution too. A GitLab whose certificate comes from a
company CA takes that CA on the connection (*Corporate CA (PEM)*). Redirects are not followed and TLS verification cannot
be turned off. See `docs/deployment-network.md`.

## Which token to create

GitLab has three kinds of access token. They take the same scope names; they differ in who they act as.

| Kind | Where | Acts as | Use it when |
|---|---|---|---|
| **Group access token** (recommended) | Group > Settings > Access tokens | a bot user (`group_<id>_bot_<hash>`), not a person | one token for a whole group (`monarch`, for example); the role you choose is the bot's role in the group and its subgroups and projects |
| Project access token | Project > Settings > Access tokens | a bot user, not a person | the connection reads one project only |
| Personal access token | your avatar > Edit profile > Access tokens | the person | only for an account dedicated to the dashboard (a service account). A person's own token stops working when the person leaves, and reaches whatever that person reaches |

Give the token a **name**, an
**expiry date** (as short as you can maintain: the connection stops working the day it expires), the **role Reporter**
(group and project tokens only: see "The role" below) and the scopes of the next section. GitLab shows the token **once**.

On the connection form choose *Personal, group or project access token (PRIVATE-TOKEN)* and paste the token into
*Credential*. The other choice, *OAuth or bearer token (Authorization: Bearer)*, is for an OAuth token and takes the same
scopes. An OAuth application secret (`gloas-…`) is not an access token and is not supported.

## The scopes

The names are GitLab's own. `api` already includes `read_api`, so a token that has `api` never needs both.

| Feature | Scope it needs | Without it |
|---|---|---|
| Repository discovery | `read_api` (or `api`) | The repository list is empty or the request is refused. |
| Refs, trees and files | `read_api` (or `api`) | No branch or tag SHA and no manifest detection; AI review cannot read files. |
| Manual scan (clone) | `read_repository` (or `api`) | A manual scan fails at the clone. |
| Dependency updates | `read_api` (or `api`) | The Dependency updates page is empty. |
| Issues (open, comment, close, reopen), only with Issues on | `api` | Opening, commenting, closing and reopening issues is refused; the issue binding check says so. |
| Issue read-back (polling), only with Issues on | `read_api` (or `api`) | Polling the issues back reports a partial result. |
| Assignee lookup by e-mail, only with Issues on | `read_api` (or `api`) | The assignee stays empty; the issue is still opened. A token that is not an administrator matches only an e-mail address the user made public. |
| Webhook | none: the token is not used | A person registers the hook in GitLab (role Maintainer in the project). |

So the whole list is:

- **Issues off:** `read_api` and `read_repository`.
- **Issues on:** `api` and `read_repository`.

Nothing else is needed. `read_user` is not needed. Leave out `sudo`, `admin_mode`, `write_repository`,
`write_registry`, `read_registry`, `create_runner`, `manage_runner`, `k8s_proxy`, `ai_features`, `read_service_ping`,
`read_virtual_registry` and `write_virtual_registry`: the connection does not use them, and the connection test warns
when a token carries one (it warns; it never refuses the token).

## The role: Reporter

A scope says what the token may ask for; the **role** says what the account may see in each project. The rule is one
sentence: **the dashboard needs the role Reporter**, on the group or project the token belongs to (or, for a personal
token, on each project).

| Feature | Role in a private project | Role in an internal or public project |
|---|---|---|
| Discovery | Guest is enough to list it | none: the project is listed without membership |
| Refs, trees, files, clone | **Reporter** (a Guest sees code only in public and internal projects) | none: read only |
| Dependency updates | **Reporter** | none: a Guest sees merge requests |
| Issues | **Reporter** | **Reporter**: a Guest can open a confidential issue but sees only its own, and editing the due date or labels needs Planner or higher |
| Webhook | the person who registers it: Maintainer | the same |

Developer is not needed and a Guest is not enough. A **Planner** or **Guest** gets a warning to become Reporter.

### Membership versus internal and public projects

Repository discovery lists **every project the token can see**, not only the projects the account is a member of:
on a self-managed GitLab that includes the **internal** and the **public** projects (gitlab.com has no internal
projects). So a token with no membership in a project can still list it, scan it and read its dependency updates;
it can only read. That is why a group's projects can be listed although the bot was never added to them.

At the **review step** of Inventory › Repository discovery (the single request GitLab answers per project) every project
shows a role chip beside the visibility chips:

| Chip | Meaning |
|---|---|
| Role: Owner, Maintainer, Developer, Security Manager | Reporter or higher: enough to read the code and to open and close issues. |
| Role: Reporter | The same. |
| Role: Planner, Guest | In a private project the code cannot be read and issue metadata cannot be edited. Make the account Reporter. |
| Not a member: read only | An internal or public project the account only sees: discovery, scans and dependency updates work; for issues add the service account as Reporter. Such a project stays importable. |

The repository list itself is read without the role (GitLab's `simple=true` list carries none, and a request per row
would be too many), so the chip appears at the review step, and in the list for a project looked up by its path. When you
bind a project to GitLab issues (Project settings > Issue tracker target), the binding check reads the role again and
warns when it is below Reporter: confidential issues may not be visible, the due date cannot be updated, close and
reopen may fail. The warning never blocks the binding.

## What the connection test shows

Save the connection, then **Test connection** (on the edit page). The card shows the answer, the rate limit and, since
the token's scope work, **what GitLab says about the token**:

1. `GET /api/v4/projects?per_page=1&membership=true`: the token is accepted. The card says how many projects the account is a member of
   (GitLab's `X-Total`) and that discovery lists internal and public projects too.
2. `GET /api/v4/user`: who the token signs in as. A bot user is a project or a group access token (*Token: group access
   token*, *Signed in as: group_12_bot_…*), anything else a personal access token.
3. `GET /api/v4/personal_access_tokens/self` (GitLab 15.5 and later): the token's **scopes**, its **expiry date** (or
   *never*) and its name.

Below them the card lists each feature of the connection as *available*, *missing*, *not confirmed*, *turned off* (Issues
features while Issues is off) or *note* (the webhook), and the warnings:

- **Missing** only when GitLab said so: a scope list without the scope. A feature the test could not check is **not
  confirmed**; it is never shown as available.
- **GitLab did not report this token's scopes** (GitLab before 15.5, or an OAuth token): the scope row says so and every
  feature that depends on a scope is *not confirmed*. The request for the project list proves discovery only.
- **Warnings** (the connection is still saved and the test still passes): `api` while Issues is off (`read_api` would
  do), any scope of the "leave out" list above, and an expiry within 14 days (or already passed).
- The test checks scopes, not the role: whether the account is Reporter shows at the review step, above.

The detection is information, not a gate: a failing `user` or `self` request leaves its rows out and never fails the
test. Nothing about the token is saved: the scopes and the expiry are read at test time and shown, there is no
column for them.

## The legacy setting: `GITLAB_API_TOKEN`

Before connections existed, one GitLab was configured on the Settings page, under a tab called SCM Integration:
`GITLAB_URL` and `GITLAB_API_TOKEN`. That tab is gone (0.8.27); its address opens Integrations › Connected features. The
settings keep working (set in the environment, or stored in the database by the old tab), and show on the Integrations
page as *GitLab (legacy settings)* until a connection is saved for the same host (a saved connection takes the host
over; the setting is not copied). The **Legacy settings** card under the connections table lists each one that still
has a value, its source and its state, and an administrator clears a database-stored value there (an environment value
is removed from the deployment). The token has the same scope and role rules as above: `read_api` and
`read_repository`, and `api` instead of `read_api` when the token also manages issues. There is no Test button for the
legacy settings any more: convert them to a connection and use that connection's **Test**. The header the legacy token
is sent with follows its form (a `glpat-` token, or any token shorter than 40 characters, in `PRIVATE-TOKEN`; any other
as a Bearer token).

## When the test fails

The card shows a fixed sentence and a **reference**; GitLab's own answer is in the application log under that reference.

| The card says | Check |
|---|---|
| Credential rejected | The token is complete, not expired or revoked, and its kind matches the *Authentication* choice (an access token is PRIVATE-TOKEN). |
| Access denied | The token's account is blocked, or GitLab refuses this request for the token's scopes or role. |
| Not found: check the API address | The address is the GitLab itself and `<address>/api/v4` is reachable; the *API address* field is for a proxy that serves the API elsewhere. |
| Refused (GitLab answered HTTP 200, but not with its API) | A login page or a proxy answers at the address: check the address. |
| Rate limited | GitLab asked for a pause; wait the time shown. |
| No answer | DNS, a firewall, a proxy or a timeout; for a certificate error paste the company CA into *Corporate CA (PEM)*. |
| *Token scopes: GitLab did not report this token's scopes* | Not an error: GitLab before 15.5, or an OAuth token. |

The test passes while some features are *missing*; what a missing feature does is in the scope table above:

| Symptom | Check |
|---|---|
| Discovery lists nothing, or a project is missing | The scope `read_api` is missing, or the project is private and the account is not a member. |
| A manual scan fails at the clone | The scope `read_repository` is missing (the test shows it as *missing*), or the role is below Reporter in a private project. |
| Opening an issue is refused | The scope `api` is missing (Issues needs it), or the role is below Reporter. |

## What not to share

Never paste a token (`glpat-…`) anywhere but this form: not in a chat, a ticket or a mail. The group and project paths
and the bot user's name are not secrets. When a trial is over, revoke the token in GitLab and delete the connection.
Use the least access that works: a group or project access token with Reporter and the scopes above, never an
administrator's personal token.

## Sources (GitLab documentation, read 2026-10-07)

- Access token scopes (`api`, `read_api`, `read_repository`, the others): <https://docs.gitlab.com/security/tokens/access_token_scopes/>
- Roles and permissions (Guest, Planner, Reporter; project code and merge requests; confidential issues and metadata):
  <https://docs.gitlab.com/user/permissions/>
- Confidential issues (a Guest sees only the ones they created):
  <https://docs.gitlab.com/user/project/issues/confidential_issues/>
- Projects API (`membership`, `simple`, `permissions.project_access` and `group_access`):
  <https://docs.gitlab.com/api/projects/>
- Group and project access tokens (bot users, role choice):
  <https://docs.gitlab.com/user/group/settings/group_access_tokens/> ·
  <https://docs.gitlab.com/user/project/settings/project_access_tokens/>
- Personal access tokens API (`GET /personal_access_tokens/self`): <https://docs.gitlab.com/api/personal_access_tokens/>
- Users API (`GET /user`, `GET /users?search=`): <https://docs.gitlab.com/api/users/>
