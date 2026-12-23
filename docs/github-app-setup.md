# Connecting GitHub: a GitHub App or a personal access token

GitHub connections are made on **Integrations › Connections** (`/config/integrations`, admins only). One connection per
host: github.com, a GHE.com subdomain (GitHub Enterprise Cloud with data residency) or a GitHub Enterprise Server.
A GitHub connection serves SCM (repository discovery, scan refs and trees, file content for AI review and dependency
pull requests, as those parts arrive) and, with **Issues** on, GitHub Issues for the projects bound to one of its
repositories (Project settings > Issue tracker target; INTG-05 part B). A public repository cannot be bound. The
GitHub issues opened before keep using the `GITHUB_API_TOKEN` setting.

Two ways to authenticate:

- **A GitHub App (recommended).** The application signs a short JWT with the App's private key and asks GitHub for an
  installation token, valid for at most one hour and narrowed to the permissions it needs. The key stays in the
  application; nothing that leaves it can be used for longer than an hour.
- **A fine-grained personal access token.** Simpler, tied to a person, valid until it expires. A classic token
  (`ghp_…`) works too, but it grants far more than this needs: the page saves it with a warning.

## What the token needs

The names are GitHub's own; the connection form shows the same list in its **What this token needs** card, with a Copy
button. A GitHub App or a fine-grained token asks for **permissions**, a classic token for **scopes**.

| Feature | GitHub App | Fine-grained token | Classic token |
|---|---|---|---|
| Repository discovery | `Metadata: read` | `Metadata: read`, **Only select repositories** | `repo` (`public_repo` lists public repositories only) |
| Refs, trees and files; manual scan (clone) | `Contents: read` | `Contents: read` | `repo` |
| Dependency updates | `Pull requests: read` | `Pull requests: read` | `repo` |
| Issues and issue read-back, only with Issues on | `Issues: read and write` and `Metadata: read` | `Issues: read and write` and `Metadata: read`; labels and assignees need push access to the repository | `repo` |
| Assignee lookup by e-mail, only with Issues on | no permission is listed for GitHub's user search; when it returns nothing the assignee stays empty | the same | `repo` |
| Webhook | the App's own webhook stays inactive; a person with admin rights registers a repository or organization webhook | the same | the same |

Without a permission the feature stops: no repository list, no branch SHA or manifest, a manual scan that fails at the
clone, an empty Dependency updates page, issues refused. An App needs no role: the installation is the access, so
install it on the repositories to read. A token reads what its user can read.

Prefer a GitHub App, then a fine-grained token. A classic token is accepted with a warning: its `repo` scope includes
write access this connection does not need. Leave out `admin:*`, `delete_repo`, `workflow` and `write:*` scopes (the
test warns when a classic token has one), and, on an App or a fine-grained token, any permission not in the table.

## Addresses

| Edition | Address on the form | API address |
|---|---|---|
| github.com | fixed: `https://github.com` | `https://api.github.com` |
| GHE.com | `https://<subdomain>.ghe.com` | `https://api.<subdomain>.ghe.com` |
| GitHub Enterprise Server | `https://<host>` | `https://<host>/api/v3`, or the address you type |

Every address must be `https`. Private networks are allowed (an Enterprise Server is usually inside one); loopback,
link-local and cloud metadata addresses are refused, after DNS resolution too. An Enterprise Server whose certificate
comes from a company CA takes that CA on the connection (*Corporate CA (PEM)*). See `docs/deployment-network.md`.

## A GitHub App on github.com or GHE.com

On GitHub (your organization's settings, or your own account's):

1. **Settings › Developer settings › GitHub Apps › New GitHub App.**
   - Name: anything, for example "Sabotix".
   - Homepage URL: any address (your organization's site is fine).
   - **Webhook: untick Active.** The application does not take webhooks yet.
   - Repository permissions: **Metadata: Read-only** (GitHub sets it), **Contents: Read-only**, **Pull requests:
     Read-only**, and **Issues: Read and write** when the connection is to open issues (Issues on). Nothing else.
     The issue calls get a token for the one repository they concern, with Issues and Metadata only.
   - Where can this GitHub App be installed: **Only on this account**.
2. **Create GitHub App.** Note the **Client ID** (`Iv23li…`) or the **App ID** (a number); either goes in the form's
   *App ID or Client ID* field. GitHub recommends the Client ID.
3. **Generate a private key.** A `.pem` file downloads once. Keep it on your own disk and do not share it.
4. **Install App** on the account or organization, **Only select repositories**: the repositories to scan. The address
   of the installation page ends in the **Installation ID**: `https://github.com/settings/installations/<id>` for an
   account, `https://github.com/organizations/<org>/settings/installations/<id>` for an organization.

On **Integrations › Connections › Add connection**: Provider *GitHub*, the edition, a name, *GitHub App*, the App ID or
Client ID, the Installation ID, and the content of the `.pem` file pasted into *Private key (PEM)*. Save, then
**Test connection**. The test shows three steps:

1. `GET /app` with the App's JWT: GitHub knows the App and its key.
2. `POST /app/installations/<id>/access_tokens`: an installation token (Metadata, Contents and Pull requests, read),
   with its lifetime. It is kept in the application's memory only.
3. `GET /installation/repositories?per_page=1`: how many repositories the installation can see, and whether it was
   installed on *all* or *selected* repositories. Add a repository to the installation on GitHub, not here.

Under the steps the card reads what GitHub says about the App and what the connection can do with it:

- **App permissions:** the permissions the App asks for (`GET /app`, in the first step's answer), each with its highest
  level. A permission missing from the table above makes the feature that needs it *missing*. When GitHub does not report
  them (an older Enterprise Server), the row says so and the features are *not confirmed*.
- **Repository access:** a note when the installation is on *all* repositories of the account: discovery then lists every
  one of them.
- **Features:** each feature as *available*, *missing*, *not confirmed*, *turned off* (the Issues features while Issues is
  off) or *note* (the webhook). *Available* needs proof; a feature the test could not check is never shown as available.
- **Warnings:** a permission this connection does not need. They never fail the test or stop the connection from being
  saved.
- When GitHub refuses the installation token with 422 because the App lacks a permission, the sentence names the
  permissions the App is missing.

A GitHub App has no expiry the card can show: its installation token is minted for the test and lives at most an hour.

After saving, the form shows the key's fingerprint and size, never the key. The fingerprint is the one GitHub lists
next to the App's private keys (`SHA256:…`), so you can tell which key is in use. To rotate the key: generate a new one
on GitHub, paste it, save, test, then delete the old one on GitHub.

### What not to share

Never paste the `.pem` file, a line of it, a personal access token, an installation token (`ghs_…`) or the App's
client secret anywhere but this form. The App does not need a client secret: do not create one. The App ID, the Client
ID, the Installation ID and the repository names are not secrets.

## A GitHub App on GitHub Enterprise Server

An App registered on github.com (or on another Enterprise Server) **cannot be installed on your Enterprise Server**:
the App is registered on the instance itself, by an organization owner there. Either follow the steps above in your
Enterprise Server's own settings, or register the App from a **manifest**, which fills the settings in for you.

The application does not run the manifest flow itself: the flow redirects to an address GitHub's browser session can
reach, and it hands the private key back in an HTTP answer, so it is safer done once by hand. The steps, from GitHub's
documentation ("Registering a GitHub App from a manifest"):

1. Save this page as `manifest.html` on your own computer, with your host, organization and a redirect address of your
   choice (the redirect address does not have to answer: you only need the `code` it receives):

   ```html
   <form action="https://ghes.example.com/organizations/ORG/settings/apps/new" method="post">
     <input type="hidden" name="manifest" value='{
       "name": "Sabotix",
       "url": "https://secops.example.com",
       "public": false,
       "redirect_url": "https://secops.example.com/github-app-registered",
       "hook_attributes": {"url": "https://secops.example.com/no-webhook", "active": false},
       "default_permissions": {"metadata": "read", "contents": "read", "pull_requests": "read"}
     }'>
     <button type="submit">Register the GitHub App</button>
   </form>
   ```

2. Open it in a browser signed in to the Enterprise Server as an organization owner, press the button and confirm. The
   server redirects to the redirect address with `?code=<code>` in it; copy the code from the address bar.
3. Within one hour, exchange the code (no credential is needed; the code is single-use):

   ```sh
   curl -sS -X POST -H 'Accept: application/vnd.github+json' \
     https://ghes.example.com/api/v3/app-manifests/<code>/conversions > app.json
   ```

   `app.json` holds `id` (the App ID), `client_id` and `pem` (the private key). Write the key to a file without
   printing it, for example `python3 -c "import json; open('app.pem','w').write(json.load(open('app.json'))['pem'])"`,
   then delete `app.json`.
4. Install the App on the organization (only the repositories to scan) and note the Installation ID from the
   installation page's address, as above.
5. Add the connection with the edition *GitHub Enterprise Server*, your address, and the App ID, Installation ID and
   key. Leave the API address empty unless your API is not at `<address>/api/v3`.

An older Enterprise Server may refuse the REST API version header the application sends (`X-GitHub-Api-Version:
2022-11-28`). The test then asks again without it and says so on the result card.

## A fine-grained personal access token

**Settings › Developer settings › Personal access tokens › Fine-grained tokens › Generate new token**:

- Resource owner: the account or organization that owns the repositories (an organization may have to approve it).
- Expiration: as short as you can maintain; the connection stops working when it expires.
- Repository access: **Only select repositories**: the repositories to scan.
- Permissions: Repository permissions **Metadata**, **Contents** and **Pull requests**, Read-only; **Issues**, Read and
  write, when the connection opens issues. Without push access to a repository GitHub drops an issue's labels and
  assignee silently; the binding's validation warns about it.

On the form, choose *Fine-grained personal access token* and paste the token (`github_pat_…`). The test asks
`GET /user` (whose token it is) and `GET /user/repos?per_page=1` (that it can list repositories), and reads two headers of
the first answer:

| The card shows | From | What it means |
|---|---|---|
| **Token:** classic or fine-grained | `X-OAuth-Scopes`, the `ghp_` prefix | A classic token answers with `X-OAuth-Scopes`; a fine-grained one does not. |
| **Token scopes** (classic) | `X-OAuth-Scopes` | The scopes of the token, compared with the table above: a feature that needs `repo` is *missing* when only `public_repo` is there. |
| **Token scopes** (fine-grained) | not available | **GitHub does not report a fine-grained token's permissions.** The card says so: a missing permission shows as a 403 or 404 in the step that needs it, and the features are *not confirmed*. Only repository discovery is proven, by the repository list that answered. |
| **Expires** | `GitHub-Authentication-Token-Expiration` | The expiry date, and a warning within 14 days. A token without the header shows no row: a proxy may have removed it, so its absence is not "never". |

A classic token also gets the warning that `repo` includes write access, and one for each scope it carries from the
list above (`admin:*`, `delete_repo`, `workflow`, `write:*`).

## Limits

GitHub allows an installation or a token 5,000 requests an hour or more, and limits bursts ("secondary rate
limits"). The application sends a connection's requests one after another, at least 0.1 s apart, and when GitHub
answers that a limit was hit it stops calling that connection for as long as GitHub asks (`Retry-After`, or until the
limit resets; a minute when GitHub names no time). These are fixed in the code, not settings.

## Polling and webhooks

Linked GitHub issues are read every 10 minutes from the repository's issue list (`since` the last poll; a budget of
300 requests an hour per connection, of the 5,000 an hour GitHub allows), and an issue closed by hand, with its
reason (for example *not planned*), shows on the finding page without changing the finding. An optional
repository or organization webhook (content type `application/json`, signed with `X-Hub-Signature-256`) makes that
faster and can start a scan on a push; it is separate from the App's own webhook, which stays inactive, and is off by
default. `docs/tracker-sync.md` has the steps and the limits.
