# Tracker sync: polling, read-back and webhooks

When a finding has an issue in GitLab, GitHub, Jira or Azure Boards, someone can close or reopen that issue by hand.
The dashboard notices, shows it, and **never changes the finding because of it**. This guide describes how it notices
(polling, and optionally webhooks), what it shows, how to turn the optional parts on, and what to check when it does
not work. Setup of the connections themselves is in `docs/gitlab-setup.md`, `docs/github-app-setup.md`, `docs/jira-setup.md`,
`docs/azure-devops-setup.md` and `docs/bitbucket-setup.md`; what each path needs on the network is in
`docs/deployment-network.md`, "Inbound: provider webhooks (optional)".

## At a glance

| | Default | Needs |
|---|---|---|
| Polling of linked issues | **on**, every 10 minutes, per connection | a connection with **Issues** on |
| The band, chips and filters | always shown for a link that was read | nothing |
| Inbound webhooks | **off** in the installation, and off per connection | two switches and a secret (below) |
| Push and tag events start scans | **off** | a third switch, the two above and `MANUAL_SCAN_ENABLED` |

Production stays with webhooks **off** (decision K32 a): polling alone is enough, with a delay of at most 10 minutes.
Nothing in this guide needs the inbound path.

## The finding never changes

The state read from the tracker is stored on the *link* (`tracker_state`, with the provider's own word, its own
timestamp and which read wrote it). A finding is closed or reopened only by the dashboard's own rules (a scan, a
decision, a person) and the issue follows the finding, never the other way round (decision K8 a). Reading is not
audited row by row; the changes the application itself makes are.

### Issues opened by rules, and grouped issues

Rules (INTG-12, [issue-rules.md](issue-rules.md)) can open issues, and a rule written with component grouping opens one
issue for all the findings of a component and version. Such an issue is an `issue_link` row with `group_id` set and
`finding_id` NULL; polling, read-back, the `orphaned` state and the pacing read it like any other link, and the Issue
tracking report shows it as one row. The rule of this page holds for it: a close in the tracker changes no finding, and
the finding cards show the difference. The group closes and reopens by its members' state, not by the tracker.

## Polling

**Cadence.** The `tracker_poll` job runs every 10 minutes (minutes 9, 19, 29, 39, 49 and 59; the scheduler's
timetable is the only place the schedule lives). It polls every connection that is enabled, has **Issues** on, has
polling on (the *Polling* card on the connection page) and whose provider can read issues. Bitbucket has no issues,
so it has no polling. The settings-based connections that predate the Integrations page are polled too; their summary
goes to the log only.

**What is polled.** The links that are `linked` or `orphaned`:

- every link whose issue the dashboard last knew as **open**, and
- links whose issue **closed within the last 30 days** (decision K34 a). An older closed link is not polled, so an
  issue reopened by hand after a month is not noticed.

Links still being created are not read.

**How it reads.** Two lanes per connection, one connection after another within a two-minute run budget:

1. *Change lane.* The provider's batch endpoint, so a thousand links are a few requests: GitLab
   `GET /projects/:id/issues?iids[]=…` (100 per request), Jira Cloud `POST /rest/api/3/issue/bulkfetch` (100) and Data
   Center `POST /rest/api/2/search` with `key in (…)`, Azure DevOps `POST …/_apis/wit/workitemsbatch` (200), GitHub the
   repository's issue list sorted by update time and filtered by a `since` cursor (pull requests in the list are
   skipped). The cursor moves only when every repository of the connection was listed in full.
2. *Verification lane.* Five single reads per connection per poll, links never read first, then the least recently
   read, plus any link the batch did not return. This is how a **deleted** issue or project is found: a link is never
   marked missing from a batch answer alone. A confirmed 404 turns the link `orphaned`; if the issue answers again,
   the next poll restores it.

**Budgets.** Each connection has a request budget per hour, a constant in the code (nobody tunes it). The hour starts
with the connection's first request after the previous hour ended. Every read counts: polls, *Poll now*, *Check now*
and the single read a webhook triggers.

| Provider | Requests per connection per hour | What the provider allows (page, see Sources) |
|---|---|---|
| GitLab | 600 | GitLab.com: 2,000 requests a minute for an authenticated user; self-managed instances set their own |
| GitHub | 300 | 5,000 an hour for a token or an App installation (an installation up to 12,500); secondary limits of 900 points a minute |
| Jira | 300 | Cloud: an hourly points quota plus burst limits (API-token traffic is governed by the burst limits); Data Center: the instance's own rate limiting |
| Azure DevOps | 120 | 200 throughput units in a sliding five-minute window (an abstract unit; the cost of a call cannot be computed) |

A spent budget makes that connection's poll *skipped* until the next hour; the card says so ("n of cap"). The cap is a
fraction of what the provider allows, so polling cannot starve the other calls the same credential makes.

**Pauses.**

- **401 or no usable credential:** the connection pauses until its hour window ends. Saving a new credential on the
  connection page lifts the pause at once.
- **429 or a rate limit:** the connection pauses for the provider's `Retry-After` (a minute when none is given, at most
  two hours).
- **A 5xx or a timeout:** only that run skips the connection.

A paused connection makes the job's run *partial*, not green, in Job Health. The Polling card says until when and why;
a finding page whose link cannot be read says "has not answered since …" and, when the connection is paused, until
when.

**Poll now and Check now.**

| Button | Where | Who | Limit | What it does |
|---|---|---|---|---|
| *Poll now* | the Polling card on the connection page | administrators | once a minute per connection | one poll of that connection, within the same hourly budget, audited as `integration_connection_polled`; stops after about 20 seconds (the next scheduled poll finishes a big connection) |
| *Check now* | the band on the finding page (shown when the tracker differs or does not answer) | administrators, security administrators, and the Project's owners (decision K36 a) | once a minute per link, whoever clicks | one single read of that link's issue, counted against the budget, audited as `issue_link_read`; the finding does not change |

Neither can read when polling is off, the connection is disabled or Issues is off. Both keep a 429 pause. Behind a
401 pause, *Poll now* lifts the pause and reads once (to try a credential that was fixed elsewhere); *Check now* reads
once and leaves the pause as it is.

**Where to look.** The connection page's *Polling* card (last poll, links polled, requests this hour, how it reads,
next poll); the *Sync* column of Integrations › Connections; Job Health, row `tracker_poll`.

## What the read-back shows

A link that has been read shows what the tracker says wherever the link is shown. Times are in the scheduler's zone
(Europe/Istanbul); the provider's own word (a Jira status name, a GitHub `state_reason`, an Azure `System.State`) is
shown as the provider wrote it and is not translated.

**The band on the finding page**, under the issue button (it is at most 520 px wide):

| Situation | What it says |
|---|---|
| The issue was closed by hand and the finding is open | a warm box: "Closed in <tracker> by hand on <time> (<detail>) — the finding is still open." with "The finding does not change because of this: verify the fix or rescan." and when and by what it was read (polling, webhook, *Check now*) |
| The issue was reopened by hand and the finding is closed | "Reopened in <tracker> by hand … — the finding is closed here as <reason>" (a false positive, risk accepted, fixed, a duplicate, out of scope) |
| They agree | one grey line: "<tracker>: <state> · read <time> by <source>" |
| The tracker does not answer | "<tracker> has not answered since <time>: <reason>" with the age of what is shown, and until when a paused polling is paused |
| The issue or its project is gone | "<tracker> no longer has this issue" or "The issue's project is gone …": nothing is written to it any more and a new issue can be created; polling restores the link if the issue answers again |
| Never read | no band |

**The Tracker chip** is the same component everywhere: on the project page's *Linked Issues* table (with header chips
"n differ from the tracker" and "n not answering"), on the Issue Tracking report, and in the Finding cell of /findings,
/triage and /my-queue. A green dot means the tracker agrees, a yellow dot means it differs, grey means unread, not
answering or gone.

**Filters.**

- Issue Tracking report: a fourth tile, *Differ from tracker*, and a *Tracker* filter (*Agrees with the finding*,
  *Differs from the finding*, *Not answering*, *Gone*). The filter applies with its Apply button.
- /findings, /triage and /my-queue: *Issue* under More filters (`issue=linked`, `none` or `drift`). The same filter
  reader serves the bulk actions, so a bulk action acts on exactly the set on screen.

## Webhooks (optional)

A webhook makes the notice faster: a minute or two instead of up to ten. It is a **hint**. The body of a delivery is
used only to find out *which* issue (or which push) the provider means; its claim about the state is never written.
The dashboard asks the tracker's API and records the answer, so a forged or stale body cannot change what the dashboard
shows.

### Turning it on

1. **The installation switch.** `INTEGRATION_WEBHOOKS_ENABLED` (Integrations › Connected features › Integration switches › Inbound webhooks;
   administrators; a confirmation is asked; off by default). Opening an inbound path is a deployment decision: the
   provider must be able to reach the dashboard (see "The inbound network path").
2. **The connection's secret.** On the connection page, *Webhooks* card, **Generate secret**. The URL
   (`/integrations/webhooks/<id>`, with the connection's random public id, not its number) and a secret that starts
   `whsec_` appear. **The secret is shown once**, with a *Copy* button, and stored write-only as
   `INTEGRATION_CONNECTION_<id>_WEBHOOK_SECRET`; paste it into the provider at once. Never paste it into a chat or a
   ticket.
3. **The connection switch.** *Accept webhooks from <host>* on the same card. It stays disabled until the installation
   switch is on and a secret exists.
4. **Register the hook on the provider** (next section; the card lists the same steps), then use the provider's test
   button. The delivery shows on the card within a minute (*Deliveries*: last delivery, today's counts, last
   rejection).

With either switch off, for an unknown id, a disabled connection or a connection without a secret, the path answers
`404` with the same body, so nothing reveals which. Jira Data Center connections cannot turn webhooks on (below).

**Rotation.** *Rotate secret* replaces the secret and invalidates the old one **at once**; deliveries are refused until
the new one is pasted into the provider. The audit log records `integration_webhook_secret_rotated` with `***`. Rotate
when a secret may have leaked and whenever the person who knew it leaves. Turning the switches on or off, and the scan
switch, are audited too.

**Limits.** A body over **1 MiB** is refused with 413 before it is parsed. More than **120 deliveries a minute** from
one address, or to one hook, are refused with 429. Choose only the events listed below at the provider; every event
costs the limit even when it is ignored.

### What happens to a delivery

| Answer | Meaning |
|---|---|
| `404 not_found` | a switch is off, the id is unknown, or the connection cannot accept (all alike) |
| `413 too_large` | the body is over 1 MiB |
| `401 rejected` | the signature, token or credentials are wrong or missing (a counter and a reason on the connection row; no row is stored) |
| `400 malformed` | the body is not JSON |
| `202 ignored` | an event that is not read (a ping, a comment, a label, a pull request, a push while the scan switch is off) |
| `202 queued` | accepted; the minute job `webhook_dispatch` reads the issue from the tracker's API |
| `200 duplicate` | the same delivery id again (a retry or a manual redelivery) within 72 hours |

The answer is sent within a second and no outbound request is made before it. A queued issue event is matched to an
open link of that connection; an issue the dashboard did not open is counted as *ignored* and nothing is requested. A
tracker failure is retried with backoff (30 s up to 2 h, five attempts) and then dead-lettered.

### Per provider

| Provider | Header the delivery is verified with | Delivery id (the duplicate check) | Events read |
|---|---|---|---|
| GitLab | `X-Gitlab-Token` (the secret token); or, with GitLab's signing token pasted on the card, `webhook-signature` (see the note) | `webhook-id`, else `Idempotency-Key`, else `X-Gitlab-Event-UUID`, else a hash of the body | Issues events; Push events and Tag push events with the scan switch |
| GitHub | `X-Hub-Signature-256` (HMAC-SHA256; the SHA-1 `X-Hub-Signature` is **refused**) | `X-GitHub-Delivery` | `issues`; `push` with the scan switch |
| Jira Cloud | `X-Hub-Signature: sha256=…` (HMAC-SHA256) | `X-Atlassian-Webhook-Identifier` | `jira:issue_created`, `_updated`, `_deleted` |
| Bitbucket Cloud and Data Center | `X-Hub-Signature: sha256=…` (HMAC-SHA256) | `X-Request-UUID` (Cloud), `X-Request-Id` (Data Center) | `repo:push` (Data Center: `repo:refs_changed`), only with the scan switch; Bitbucket has no issues |
| Azure DevOps | HTTP basic authentication, no signature | the notification `id` with the `subscriptionId` | `workitem.updated`, `created`, `deleted`, `restored`; `git.push` with the scan switch |
| Jira Data Center | not accepted (see below) | | |

All comparisons are constant-time over the raw body.

**GitLab** (project or group: Settings > Webhooks > Add new webhook).

- URL: the one on the card. In **Secret token**, paste the secret. Keep *Enable SSL verification* on.
- Triggers: **Issues events**. Add *Push events* and *Tag push events* only when the connection's scan switch is on.
- A self-managed GitLab refuses to send webhooks to a local or private address by default. Its administrator allows it
  under Admin > Settings > Network > Outbound requests ("Allow requests to the local network from webhooks and
  integrations") or adds the dashboard's address to the allowlist there.
- Test with *Test > Issues events*.
- **Signing token (optional).** GitLab (19.0 behind a feature flag; generally available in 19.1) can also sign each
  delivery: *Generate signing token* in the webhook's settings. **GitLab generates this token** (`whsec_` followed by
  base64) and shows it once; you cannot type your own, so the dashboard's secret cannot be used as one. Copy it and
  paste it into **GitLab signing token** on the connection's *Webhooks* card. It is checked strictly (`whsec_` and
  base64 of 24 to 64 bytes), stored write-only as `INTEGRATION_CONNECTION_<id>_WEBHOOK_SIGNING_TOKEN`, never shown
  again, and audited as `***` (`integration_webhook_signing_token_set` / `_cleared`). The dashboard then checks
  `webhook-signature` the way GitLab's page and the Standard Webhooks specification describe: the key is the base64
  decoding of the part after `whsec_`; the HMAC-SHA256 of `"{webhook-id}.{webhook-timestamp}.{body}"`, base64, must
  equal one of the space-separated `v1,…` values; `webhook-timestamp` must be within **five minutes** of the
  dashboard's clock (our choice: GitLab says only "recent"). Once GitLab signs, the delivery is judged by the
  signature alone: if GitLab has a signing token but the card has none, every delivery is refused
  (`401`, "Signed by GitLab, but no signing token is stored here") and `X-Gitlab-Token` is not used in its place,
  even when GitLab sends both. To go back, clear the signing token in GitLab, then *Remove* it on the card. GitLab
  calls the secret token "not recommended for new webhooks" because it travels as plain text in a header: that is why
  the ingress must be HTTPS, and why polling stays the baseline. If you regenerate the signing token in GitLab, paste
  the new one on the card.
- GitLab disables a webhook that keeps failing: four consecutive failures pause it for a minute, rising to 24 hours,
  and 40 consecutive failures disable it permanently. A hook left pointing at a path that answers 404 (a switch off)
  for long enough ends up disabled; re-enable it in GitLab after fixing the cause.

**GitHub** (repository or organization: Settings > Webhooks > Add webhook).

- Payload URL: the one on the card. **Content type: `application/json`** (the default, `application/x-www-form-urlencoded`,
  is refused as malformed). Secret: the secret. Keep SSL verification enabled.
- Events: *Let me select individual events*, then **Issues**. Add **Pushes** only with the scan switch on (it carries
  new branches and tags too).
- GitHub sends a `ping` when the hook is created; it is answered `202 ignored`. GitHub wants a 2XX within 10 seconds;
  the dashboard answers in about a second.
- *Recent Deliveries* > *Redeliver* resends with the same `X-GitHub-Delivery`, so within 72 hours it is a duplicate.
- This is a repository or organization webhook, separate from the GitHub App's own webhook, which the App manifest
  leaves inactive.

**Jira Cloud** (Jira settings > System > WebHooks > Create a WebHook).

- URL: the one on the card. **Secret**: the secret. On Jira's side the secret is optional; here it is required, and a
  delivery without a signature is refused.
- Events: Issue created, updated and deleted (comments and worklogs are not read). A JQL filter for the projects bound
  to the connection keeps the volume down.
- Jira retries a failed delivery up to five times at random intervals of 5 to 15 minutes, with the same
  `X-Atlassian-Webhook-Identifier`, so a retry is a duplicate here.

**Jira Data Center: refused for now.** Atlassian's Data Center webhook page does not document a secret or a signature.
Until that is confirmed on a real Data Center installation, a Data Center connection cannot turn webhooks on and the
path answers 404 for it (an unsigned webhook is accepted from Azure DevOps alone). It is read by polling only.

**Bitbucket** (repository settings > Webhooks > Add webhook / Create webhook).

- URL and **Secret** as above. Bitbucket Cloud cannot show the secret again once the webhook is saved. A repository
  holds up to 50 webhooks on Cloud.
- Bitbucket has no issues to read here. Only *Repository: Push* (Data Center: its refs-changed event) matters, and only
  with the scan switch on.
- Data Center skips a webhook that failed five times (10 seconds, rising to 10 hours): re-check the cause and the
  webhook's state there.

**Azure DevOps** (Project settings > Service hooks > Create subscription > Web Hooks).

- **Azure DevOps service hooks carry no signature.** The delivery is authenticated with HTTP basic authentication: user
  name `webhook`, the secret as the password, **over HTTPS only** (Microsoft: you must use HTTPS for basic
  authentication on a webhook). The password travels with every delivery, so this is weaker than a signed delivery,
  and the connection page says so. Polling is the recommended way to read Azure Boards; turn webhooks on here only
  when the dashboard's address is HTTPS and reachable by Azure DevOps (decision K38 a; off by default).
- Trigger: *Work item updated* (and created, deleted, restored); with the scan switch also *Code pushed*.
- Action: the URL; the **Basic authentication** fields with that user name and password; *Resource details to send*:
  **Minimal** (the dashboard reads the work item itself, and Microsoft notes that Minimal is also the safer choice).
- A webhook cannot target localhost or a special-range address. A dashboard behind a VPN must allow Azure DevOps'
  addresses inbound.

## Push and tag events start scans (optional)

A connection with the scan switch (*Start a scan on push and tag events*, administrators, audited, off by default) turns
a push or a new tag into a **manual scan** of the Environments it concerns (decision K39 a).

- **All gates must be open**, and each is read again when the minute job takes the delivery, so turning one off stops
  deliveries already queued: the installation switch, the connection's webhook switch, the scan switch, and
  `MANUAL_SCAN_ENABLED` (Settings › Application › Manual Scans).
- **Which Environments.** The event only *selects*: its repository path or id is compared with the Environments whose
  **own stored repository address** is on this connection. A **branch push** scans the Environments last scanned on
  that branch; a **new tag** scans the Environments last scanned on a tag (a ref under `refs/tags/`, or one that looks
  like a version: `v1.2`, `1.2.3`), at the new tag. A deleted ref, an Environment never scanned, and GitHub's `create`
  event (the `push` event carries the same ref) start nothing. No address inside a body is ever fetched; the scan
  clones the Environment's own address through the connection, exactly like a manual run.
- **Limits.** One active scan per Environment still holds: a busy Environment is skipped. The same commit on the same
  Environment within 10 minutes is skipped. A connection starts at most **20 scans an hour** (an atomic counter on the
  row, shared by every pod); the rest are skipped, and the next push triggers again. A skipped event is never
  retried.
- **Audit and where to see it.** `webhook_scan_enqueued`, actor `Webhook <connection>` (a system actor). The card
  shows the last scan from a webhook with a link to it and "n of 20 this hour"; the delivery's detail line says what was
  skipped and why (`busy`, `same commit`, `hourly limit`, `refused`).

## The inbound network path

Only when webhooks are turned on. Everything else in the application is outbound.

- **Ingress.** TLS ends at the ingress; the application does not see the scheme, so HTTPS (mandatory for Azure's
  basic credential) is the ingress's job. Route only `POST /integrations/webhooks/*` from the outside and allow only the
  providers' addresses on that path: GitHub's `hooks` ranges (`GET https://api.github.com/meta`), GitLab.com's
  Web/API ranges (`34.74.90.64/28` and `34.74.226.0/24` on the page read 2026-10-05), Atlassian's outgoing ranges for
  Jira Cloud and Bitbucket Cloud (`https://ip-ranges.atlassian.com`), and Azure DevOps' ranges (the `AzureDevOps`
  service tag, or the inbound table on Microsoft's page). The ranges change; take them from the provider's page, not
  from this file.
- **Self-managed providers** inside your network need no ingress at all if the dashboard is reachable from them.
  GitLab's *local network* rule (above) applies.
- **Client address.** With `PROXY_FIX_X_FOR` set (SEC-03) the rate limit keys on the forwarded client address; without
  it, on the ingress's.
- **Nothing else changes.** The path opens no session, reads no cookie and answers only `{"status": …}`. Bodies and
  secrets are never logged; a log line carries the provider, the event, the delivery id and the first six characters of
  the public id.

**What a leaked secret can and cannot do.** With the secret, someone can send deliveries that pass verification. They
can make the dashboard read an issue it already knows (a request counted against the connection's budget), and, with
the scan switch on, queue scans of Environments whose repository is on this connection, at most 20 an hour, on the refs
they name. They **cannot** change a finding, a link or a state (the body is never written), choose a repository
address (a scan clones the Environment's own), reach another connection, or read anything. Rotate the secret on the
connection page: the old one stops at once. A GitLab signing token can do the same; if it leaks, regenerate it in
GitLab and paste the new one on the card (or *Remove* it there and clear it in GitLab).

## Troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| Every delivery answers `404` | the installation switch is off; the connection's switch is off; no secret yet; the connection is disabled; the URL's id is wrong (a copy of an old URL); a Jira Data Center connection | check the *Webhooks* card top to bottom; Connected features shows the installation switch and how many connections accept |
| `401`, "Wrong or missing signature" | the secret in the provider is not the current one (rotated, mistyped); a proxy altered the body; GitLab: the signing token on the card is not the one GitLab now uses (regenerated in GitLab) | paste the current secret; rotate if unsure; on GitLab generate a new signing token and paste it on the card, or clear it in GitLab and use the secret token |
| `401`, "Signed by GitLab, but no signing token is stored here" | the GitLab webhook has a signing token, the connection's card has none (a signed delivery is never judged by `X-Gitlab-Token`) | paste GitLab's signing token into *GitLab signing token* on the card, or clear the signing token in GitLab |
| `401`, "No signature or token" | the secret field at the provider was left empty (Jira's is optional); a header was stripped on the way | fill the secret; check the ingress passes `X-Hub-Signature*`, `X-Gitlab-Token`, `Authorization` |
| `401`, "Only the SHA-1 signature was sent" | GitHub's `X-Hub-Signature-256` did not arrive (stripped by a proxy) | pass the header through |
| `401`, "Wrong basic-authentication user name or password" | Azure DevOps: user name is not `webhook`, or the password is not the secret | correct both fields |
| `401`, "Timestamp outside the 5-minute window" | a GitLab signed delivery whose `webhook-timestamp` is more than five minutes from the dashboard's clock (a clock difference, or a delivery held up on the way) | keep both clocks in sync (NTP); only signed deliveries carry a timestamp |
| `400` | the body is not JSON: GitHub's content type is not `application/json` | set it to `application/json` |
| `413` | the body is over 1 MiB (a very large push); GitHub itself allows up to 25 MB | select fewer events; the next push triggers again |
| `429` | more than 120 deliveries a minute from one address or to one hook | at the provider, select only the events listed above |
| `202`, counted as *ignored*, nothing read | a ping, an event type that is not read, an issue the dashboard did not open, or a push with the scan switch off | expected; the detail line on the card says which |
| Accepted but the band does not change | the minute job `webhook_dispatch` has not run (see Job Health); the connection's hourly budget is spent; the tracker did not answer (the delivery is retried with backoff) | read the *Deliveries* line and the *Polling* card; polling catches up within 10 minutes |
| The provider says the hook is disabled (GitLab) or skipped (Bitbucket Data Center) | it failed repeatedly, for instance while a switch was off | fix the cause, then re-enable it at the provider |
| A push did not start a scan | a gate is closed (the detail says `the scan switch is off`, `manual scans are off (MANUAL_SCAN_ENABLED)`, …); no Environment of this repository was last scanned on that ref; the Environment is busy; the same commit was scanned within 10 minutes; 20 scans this hour | read the delivery detail; start the scan by hand from the Environment if needed |
| "Last poll skipped" | the hourly budget of the connection is spent | wait for the next hour; the card shows `n of cap`; the cap is a constant in the code, not a setting |
| "Paused until …" | a 401 (credential rejected) or a 429 (rate limit) | fix the credential on the connection page (saving a new one lifts the pause) or wait |
| *Poll now* says it was polled less than a minute ago | the one-a-minute limit per connection | try again in a minute |
| A finding page has no band | the link was never read (a poll has not run since it was created, polling is off, or the connection is paused) | wait for the next poll; check the *Polling* card |
| A closed issue is not noticed | its link closed more than 30 days ago | reopened issues past that age are not polled; reopen the finding or create a new issue |

## Sources

Read on **2026-10-05** unless stated (page dates are the pages' own).

GitLab:
- Webhooks (signing token introduced in GitLab 19.0 behind a feature flag, generally available in 19.1; "Generate
  signing token", displayed only once; its key is the base64 decoding of the part after `whsec_`; the secret token "is
  not recommended for new webhooks"; both tokens may be configured on one webhook; `webhook-id`, `webhook-timestamp` and `webhook-signature`; "validate that the timestamp … is recent", no
  number; four consecutive failures pause a webhook for a minute up to 24 hours, 40 disable it; no page date):
  <https://docs.gitlab.com/user/project/integrations/webhooks/>
- Webhook events (`Issue Hook`, `Push Hook`, `Tag Push Hook`, `object_kind`, `action` values; no page date):
  <https://docs.gitlab.com/user/project/integrations/webhook_events/>
- Webhooks and insecure internal web services (local-network requests blocked by default; Admin > Settings > Network >
  Outbound requests; allowlist of up to 1,000 entries): <https://docs.gitlab.com/security/webhooks/>
- GitLab.com rate limits (2,000 requests a minute for authenticated API traffic; self-managed limits are the
  operator's): <https://docs.gitlab.com/user/gitlab_com/rate_limits/>
- GitLab.com settings, IP range (`34.74.90.64/28`, `34.74.226.0/24` for the Web/API fleet, used for webhooks):
  <https://docs.gitlab.com/user/gitlab_com/>

GitHub:
- Validating webhook deliveries (`X-Hub-Signature-256`, `sha256=`; `X-Hub-Signature` "only included for legacy
  purposes"; constant-time comparison): <https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries>
- Best practices for using webhooks (2XX within 10 seconds; `X-GitHub-Delivery` unchanged on redelivery; `GET /meta`
  for the addresses; HTTPS with SSL verification): <https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks>
- Webhook events and payloads (`X-GitHub-Event`, `X-GitHub-Delivery`; `issues` actions; `push` `ref` and `deleted`;
  payloads capped at 25 MB): <https://docs.github.com/en/webhooks/webhook-events-and-payloads>
- Handling webhook deliveries (the `ping` event): <https://docs.github.com/en/webhooks/using-webhooks/handling-webhook-deliveries>
- Rate limits for the REST API (5,000 an hour for a token, an App installation 5,000 up to 12,500; secondary limits):
  <https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api>

Atlassian:
- Jira Cloud webhooks (`X-Hub-Signature` as `method=signature` with SHA-256; `X-Atlassian-Webhook-Identifier` the same
  across retries; five retries at 5 to 15 minutes; admin webhooks "optionally require a shared secret"; the events;
  allow-listing Atlassian's ranges): <https://developer.atlassian.com/cloud/jira/platform/webhooks/>
- Jira Cloud rate limiting (page updated 2026-10-01; hourly points quota, burst limits, `Retry-After`; API-token traffic
  "will continue to be governed by existing burst rate limits"): <https://developer.atlassian.com/cloud/jira/platform/rate-limiting/>
- Jira Data Center webhooks (no secret or signature documented; asynchronous webhooks the only option from 10.0.0):
  <https://developer.atlassian.com/server/jira/platform/webhooks/>
- IP addresses and domains for Atlassian cloud products (outgoing ranges, `https://ip-ranges.atlassian.com`; "last
  updated on April 3, 2025"): <https://support.atlassian.com/organization-administration/docs/ip-addresses-and-domains-for-atlassian-cloud-products/>
- Bitbucket Cloud, Manage webhooks (secret and `X-Hub-Signature`, the `Hello World!` example value
  `sha256=a4771c39…`; the secret "can't be viewed or retrieved once the webhook is saved"; 50 webhooks per repository):
  <https://support.atlassian.com/bitbucket-cloud/docs/manage-webhooks/>
- Bitbucket Data Center, Manage webhooks (`x-hub-signature: sha256=…`; after five failures a webhook is skipped, 10
  seconds rising to 10 hours): <https://confluence.atlassian.com/bitbucketserver/manage-webhooks-938025878.html>

Microsoft:
- Webhooks with Azure DevOps (ms.date 2026-08-07; "You must use HTTPS for basic authentication on a webhook"; no
  localhost or special-range targets; *Resource details to send*; Project settings > Service hooks; no signature is
  described): <https://learn.microsoft.com/en-us/azure/devops/service-hooks/services/webhooks>
- Service hook consumers (ms.date 2025-06-30; the Webhooks consumer's `basicAuthCredentials`, `url`, `httpHeaders`,
  `resourceDetailsToSend`): <https://learn.microsoft.com/en-us/azure/devops/service-hooks/consumers>
- Allowed address lists and network connections (ms.date 2026-02-10; inbound ranges for service hooks and the
  `AzureDevOps` service tag): <https://learn.microsoft.com/en-us/azure/devops/organizations/security/allow-list-ip-url>
- Rate and usage limits (ms.date 2025-09-15; 200 TSTUs in a sliding five-minute window; `Retry-After`):
  <https://learn.microsoft.com/en-us/azure/devops/integrate/concepts/rate-limits>

Standard Webhooks (the format GitLab's signing token follows; read on 2026-10-05):
- The specification (`whsec_` prefix and base64 secrets of 24 to 64 bytes; signed content
  `msg_id.timestamp.payload`; space-delimited `v1,` signatures; constant-time comparison; no timestamp tolerance, only
  "within some allowable tolerance", so the five-minute window used here is this application's own choice):
  <https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md>
- The reference library's test vector (`whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw`, `msg_p5jXN8AQM9LWM0D4loKWxJek`,
  `1614265330`, `{"test": 2432232314}` → `v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=`), which the dashboard's
  tests check against: <https://github.com/standard-webhooks/standard-webhooks/blob/main/libraries/python/tests/test_webhooks.py>

The batch endpoints named under "How it reads" (GitLab `iids[]`, GitHub's issue list with `since`, Jira `bulkfetch` and
`search`, Azure `workitemsbatch`) were read for the INTG-09 plan on 2026-10-05 and not read again for this guide.
