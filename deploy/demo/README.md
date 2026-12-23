# The public demo

A demo installation is the normal product with invented data that is rebuilt every night. The company
(Wobblewick Freight), its people and its projects do not exist; package names, versions, CVE ids, severities and fixed
versions are real and each has its source in `catalog.py`.

Everybody signs in with one shared read-only account (role `manager`) that the sign-in page shows. Somebody who asks for
more gets an account of their own and a trial Project.

| File | What it is |
|---|---|
| `catalog.py`, `company.py` | The vulnerabilities, and the company with its history and stories |
| `generate.py` | Writes the scanner reports and `plan.json`: `python deploy/demo/generate.py --as-of 2026-12-23 --out <dir>` |
| `load.py`, `backdate.py` | Loads them through the product's own import and services; `backdate.py` is the one place that writes dates directly |
| `seed.py`, `guard.py` | The reset command and what it refuses |
| `keycloak-demo.sh` | The shared account and the Keycloak settings a public sign-in page needs |

## Install

Use the single-node installation of `charts/README.md` with a database that holds nothing else, then add to the
dashboard values (`charts/dashboard/ci/demo-values.yaml` is a full example):

```yaml
demo:
  enabled: true
  database: dashboard            # must be the name of the database DATABASE_URL points to
  sharedAccount: visitor@example.com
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

## The nightly reset

The CronJob `<release>-demo-reset` runs `seed.py` at `demo.schedule` (default 04:00, `demo.timeZone` Europe/Istanbul).

- It builds the new data in a second schema while the demo keeps serving, then renames the two schemas in one
  transaction. A reset took 17 s on the test VM; a small node will need longer, and the job log ends with the time it
  took (`demo reset done: ... seconds=`).
- Dates are counted back from the day of the reset, so the newest upload is a few days old, the same deadlines are
  missed by the same number of days and the trend ends today. The audit log keeps the real time of the reset.
- Signed-in sessions end (the cache and the sessions of this installation are cleared).
- **Kept:** accounts that are not part of the invented company, except the shared one, and their Project memberships,
  matched by Project name. The accounts themselves live in Keycloak and are not touched.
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
account and that membership and empties the Project. Their name and e-mail are visible to whoever can read the
Project's access panel, which includes the shared account: tell them, or give them a neutral name.

## What stops a visitor from spoiling it

| Risk | What stops it |
|---|---|
| Changing the shared account's password or e-mail, adding a second factor | Required actions are off (`keycloak-demo.sh`); the gateway does not publish the account console or the admin paths |
| Locking the shared account by guessing wrong | The lockout is temporary and short. Also set a rate limit at the edge (Cloudflare) on `/realms/dashboard/login-actions/authenticate` |
| Changing any data, generating reports, adding notes | The read-only role: every state-changing request is refused except the ten listed in `tests/test_site_01_demo_access.py` |
| One visitor changing the language for the next | For the shared account the choice is kept in the visitor's own session (`services/demo_mode.py`) |
| Page hints and the What's new window | Hints are off; the window is not shown to the shared account |
| Theme | Kept by each browser |
| Heavy exports | The CSV and JSON exports stay open; the data is small. PDF and report generation are not available to the role |
| Sending mail, running scans, AI review, webhooks | No mail server or integration is configured; scans, AI review, automatic risk acceptance, issue rules, Renovate and webhooks are switched off by the seed |

The daily EPSS and KEV refresh is left at its default. The seed brings its own values.

## Not verified

The Keycloak script, the CronJob on a cluster, sessions on a real Valkey and the sign-in as the shared account have not
been run against a live installation. After the first install, check that
`/realms/dashboard/protocol/openid-connect/auth?...&kc_action=UPDATE_PASSWORD` shows the shared account no password
form, and that the account can do nothing but read.
