# The public demo

A demo installation is the normal product with invented data that is rebuilt every night. The company
(Wobblewick Freight), its people and its projects do not exist; package names, versions, CVE ids, severities and fixed
versions are real and each has its source in `catalog.py`.

Everybody signs in with one shared account that the sign-in page shows. It sees the menus and pages a security
administrator sees, administrator pages excepted, and changes nothing. Somebody who asks for more gets an account of
their own and a trial Project.

| File | What it is |
|---|---|
| `catalog.py`, `company.py` | The vulnerabilities, and the company with its history and stories |
| `generate.py` | Writes the scanner reports and `plan.json`: `python deploy/demo/generate.py --as-of 2026-12-23 --out <dir>` |
| `load.py`, `backdate.py` | Loads them through the product's own import and services; `backdate.py` moves the dates of uploads and decisions |
| `work.py` | What the people did: notes, decisions, review cases, tracker issues; and the Projects of the shared account |
| `operations.py` | What the company runs beside its findings: scans, schedules, reports, deadlines, rules, its own advisories; it dates its own rows |
| `seed.py`, `guard.py` | The reset command and what it refuses |
| `services/demo_mode.py`, `services/demo_routes.py` | What the shared account may open and send, in the product itself |
| `keycloak-demo.sh` | The shared account and the Keycloak settings a public sign-in page needs |

## Install

Use the single-node installation of `charts/README.md` with a database that holds nothing else, then add to the
dashboard values (`charts/dashboard/ci/demo-values.yaml` is a full example):

```yaml
demo:
  enabled: true
  database: dashboard            # must be the name of the database DATABASE_URL points to
  sharedAccount: visitor@example.com
  requestUrl: https://www.example.com/#demo   # where a refused change sends a visitor who wants more; empty: no link
  linkedinUrl: https://www.linkedin.com/...   # DEMO_LINKEDIN_URL: where the card asks for a comment; empty: not asked
  existingSecret: demo-visitor   # a Secret with the entry `password`; it is printed on the sign-in page
```

Then, in this order:

1. Sign in once as the first administrator, change its password and set up its second factor. Do the same for every
   other administrator. Step 2 switches these prompts off for everybody.
2. Run `keycloak-demo.sh` with `VISITOR_EMAIL` and `VISITOR_PASSWORD` (the same values as above) and
   `ADMIN_PASSWORD_FILE`. It creates the shared account in the `manager` group, sets a short temporary lockout and
   switches off every required action.
3. Seed once without waiting for the night:
   `kubectl -n <namespace> create job --from=cronjob/<release>-demo-reset first-seed`
4. Sign in once as the shared account. The next reset (or step 3 again) then gives it its Projects, which fill My queue,
   Home and Profile: which Keycloak account it is shows only after a sign-in.

## The nightly reset

The CronJob `<release>-demo-reset` runs `seed.py` at `demo.schedule` (default 04:00, `demo.timeZone` Europe/Istanbul).

- It builds the new data in a second schema while the demo keeps serving, then renames the two schemas in one
  transaction. A reset took 17 s on the test VM; a small node will need longer, and the job log ends with the time it
  took (`demo reset done: ... seconds=`).
- Dates are counted back from the day of the reset, so the newest upload is a few days old, the same deadlines are
  missed by the same number of days and the trend ends today. In the audit log what the invented people did has its own
  day; the rows of the application keep the real time of the reset.
- Signed-in sessions end (the cache and the sessions of this installation are cleared).
- **Kept:** accounts that are not part of the invented company and their Project memberships, matched by Project name.
  The shared account keeps only its link to Keycloak. The accounts themselves live in Keycloak and are not touched.
- **Gone:** everything else, including what was uploaded into a trial Project, API tokens and settings changed by an
  administrator.

### What it refuses

The command replaces all data, so it stops unless every one of these holds (`guard.py`):

- `DEMO_SEED_ENABLED` is exactly `true` (the chart sets it on the reset pod only);
- `DEMO_SEED_DATABASE` names the database it is connected to;
- the database is empty (no Product, finding, team, API token, decision or integration connection), or carries the
  marker an earlier seed wrote for this database name;
- no integration connection exists, marker or not;
- the schema holds the application's tables and nothing else, and the database role owns it.

It checks again inside the transaction that swaps the schemas. A copy of a demo database restored under another name is
refused.

## Trial accounts

Create the user in Keycloak with a permanent password (required actions are off). After their first sign-in, add them
as developer on `trial-sandbox-1` or `trial-sandbox-2` (`demo.trialProjects` sets how many). The next reset keeps the
account and that membership and empties the Project. The shared account is not shown their name or e-mail (nor an
administrator's), with one exception: a name of a single word is left as it is, so give the account two.

## What the shared account sees and may do

The account is a `manager` in Keycloak and in the database, a role that changes nothing. While
`DEMO_SHARED_ACCOUNT` names it, `services/demo_mode.py` adds two things, and removing the variable takes both away:

- **It reads as a security administrator**, on the pages in `OPEN_PAGES` of `services/demo_routes.py` and only while
  such a page is being read. The role in the database is never changed.
- **One guard runs before every view.** A request that is not a read passes for three endpoints: sign-in, sign-out and
  the language (kept in the visitor's session). A page passes when it is listed as open. Everything else, a route added
  tomorrow included, is refused: a form goes back to its page with "This is a demo; changes are switched off." and the
  link of `demo.requestUrl`, a script gets the same as JSON with status 403.

Buttons and forms are shown on purpose. `CLOSED_PAGES` in the same file names every closed page with its reason:

| Closed | Why |
|---|---|
| Users, Runners, Connections, the test report, branding | Administrator pages |
| API tokens, the token step of onboarding, `/api/v1`, `/api/v2`, `/api/v3` | Tokens; the account can neither make nor use one |
| Audit log and its export | Who did what, with e-mail and client addresses |
| Settings: authentication, mail, scans, SIEM; connected features; package registries; issue tracker targets | Internal addresses |
| Setup checklist, licence | The state of the installation |
| A scan job's report file and its log as a file | Files; the job's page itself is open, since every scan here is sample data |
| Repository discovery, project mappings, dependency updates, scan readiness, the repository step of onboarding, Run scan with a branch filled in | They ask another host |
| CSV, JSON, SBOM and suppression exports, report files, the guide as a zip | They build a file and write an audit row |
| Retroactive actions, a project's notification and approval pages, an environment's hand-made findings, a real person's profile | Opening them writes a row |
| Preview and pending matches of an internal advisory | They work through the whole inventory |

Job health is open without host names, process ids and error texts.

After a visitor has opened five pages, a small card at the bottom right asks the shared account for a star on the
product's public repository (and, when `demo.linkedinUrl` sets `DEMO_LINKEDIN_URL`, for a comment there). No other
account is sent it, and a build that names no public repository has no card. Closing it or following a link keeps it
away in that browser (localStorage); nothing is sent to the server.

## What stops a visitor from spoiling it

| Risk | What stops it |
|---|---|
| Changing the shared account's password or e-mail, adding a second factor | Required actions are off (`keycloak-demo.sh`); the gateway does not publish the account console or the admin paths |
| Locking the shared account by guessing wrong | The lockout is temporary and short. Also set a rate limit at the edge (Cloudflare) on `/realms/dashboard/login-actions/authenticate` |
| Changing any data, generating reports, adding notes | The guard described above; behind it the stored read-only role, which is refused as well |
| Learning who else has an account, or a token's prefix | Names and e-mail addresses of accounts that are not invented, and token prefixes, are taken out of every answer; a page that cannot be checked is not sent |
| Making or using an API token | Refused by the token service itself, not only by the page |
| One visitor changing the language for the next | For the shared account the choice is kept in the visitor's own session (`services/demo_mode.py`) |
| Page hints and the What's new window | Hints are off; the window is not shown to the shared account |
| Theme | Kept by each browser |
| Heavy exports | Closed, like PDF and report generation |
| Running a scan | Scanning is switched on, so its pages look alive, and can start nothing: see below |
| Sending mail, AI review, webhooks | No mail server or integration is configured; AI review, automatic acceptance of findings without a fix, issue rules, Renovate and webhooks are switched off by the seed |

### Scans, reports and rules that are only shown

`MANUAL_SCAN_ENABLED` is `true` in the demo. No scan can be queued or run all the same:

- the shared account's forms are refused (the guard above);
- for a trial account or an administrator, a scan needs an integration connection, and the demo has none (`guard.py`
  refuses a reset while one exists); cloning public addresses (`MANUAL_SCAN_PUBLIC_CLONE_ENABLED`) is written as off;
- the dispatch mode is `runner`, so the application creates no Kubernetes job and waits for a runner. The two runners
  on the list are rows: no token exists for them, so nothing can connect as one. The first reads as online because its
  last contact is written two days ahead;
- every scan in the history has ended, and every schedule is next due more than a day after the following reset. If
  resets stop, a due schedule is refused for want of a connection and says so on its page.

The PDF reports are drawn during the reset by the product itself, without an e-mail; the report schedules are next due
after the following reset too. Issue rules are saved in dry run with the switch off. The active rules of automatic risk
acceptance name packages no finding has, so the nightly job accepts nothing. "Awaiting-fix acceptances" stays empty: its
job asks the package registries, and none of the demo's language packages lacks a fix.

### Threat intelligence

The threat intelligence downloads (EPSS and CISA KEV, and the advisories) are left at their default, off. The seed
brings its own EPSS and KEV values and, on every reset, records the first-run question about these downloads as answered
with `off` (`THREAT_INTEL_DOWNLOADS_DECISION` in `system_setting`), so no card asks a visitor and no real download
replaces the demo's data. The pages show the time of the reset as a manual load of the seed's own values.

## Not verified

The Keycloak script, the CronJob on a cluster, sessions on a real Valkey and the sign-in as the shared account have not
been run against a live installation. After the first install, check that
`/realms/dashboard/protocol/openid-connect/auth?...&kc_action=UPDATE_PASSWORD` shows the shared account no password
form, and that the account can do nothing but read.
