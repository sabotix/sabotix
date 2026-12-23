---
title: Job health, audit log, and retroactive actions
type: how-to
audience: [admin, sec_admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - config.job_health
  - config.audit_log
  - config.export_audit_log
  - config_retro.index
  - config_retro.preview
  - config_retro.apply
  - config_retro.undo
settings:
  - SETTINGS_ENCRYPTION_KEY
  - SETTINGS_ENCRYPTION_KEY_PREVIOUS
enabled_by:
---

# Job health, audit log, and retroactive actions

Check that the scheduled background jobs run, read the audit log, and run an automatic decision over findings that existed before it was turned on.

## Before you start {#before-you-start}

- Administrators and security administrators (`admin`, `sec_admin`) can access **Job health**, the **Audit log**, and **Retroactive actions**.
- **Job health** and **Retroactive actions** are located in the sidebar under **Operations**.
- The **Audit log** is located under **Administration** › **Audit log**.
- Other roles are sent back to the home page with a message that they have no permission.

## Job health {#job-health}

The **Scheduled Jobs Health Panel** (menu entry **Job health**) shows the status, duration and schedule health of the daily and periodic background jobs.

![The scheduled jobs health panel with the database connections, the scheduler state and the job counts](../img/administration/job-health.png#only-light)
![The scheduled jobs health panel with the database connections, the scheduler state and the job counts](../img/administration/job-health-dark.png#only-dark)

1. Open **Operations** › **Job health**.
2. Review the summary metrics cards at the top:
    - **Monitored Jobs**: the number of jobs in the table.
    - **Healthy Jobs**: jobs that are neither overdue nor flagged as double-fire.
    - **Overdue Jobs**: jobs whose expected success is missing.
    - **Double-Fire Alerts**: jobs with an overlapping execution window in the last 24 hours.

### Scheduled background jobs {#scheduled-jobs}

The **Background Scheduled Jobs** table has one row per job:

- **Job Name**: the job's internal name.
- **Status**: The outcome of the most recent execution:
    - **Success**: the job completed. A loop that ran and found nothing to do also shows **Success**.
    - **Partial**: the run finished but part of its work failed. Hover over the badge to see the reason. For example, the nightly advisory content check (`advisory_content_sweep`) shows **Partial** when it could not open a derived finding for a package that is in no scan, and **Failed** when nothing else in that run succeeded; **View Error** then shows how many succeeded and failed.
    - **Failed**: the run ended with an error. Select **View Error** to expand **Last Error Output:**. Rows without an error show **No errors**.
    - **Running**: the job is executing now.
    - **Never Run**: no run of the job is recorded.
- **Last Run Time**: when the last run started, and under it the pod and process that ran it.
- **Duration**: how long the last run took, in seconds.
- **7-Day Runs**: the number of runs in the past seven days.
- **Alerts**: **Normal**, **Overdue** (hover over the badge for when the missing success was due) or **Double-Fire** (an overlapping execution window in the last 24 hours; the processes involved are listed under the badge).

### Notes on successful runs {#successful-run-notes}

A successful run can leave additional information without becoming a failure. Its row shows a grey **Note** button; select it to expand the muted note text. The red **View Error** button remains reserved for **Failed** and **Partial** runs.

![A successful CPE check sweep row with its grey Note button expanded](../img/administration/job-health-note.png#only-light)
![A successful CPE check sweep row with its grey Note button expanded](../img/administration/job-health-note-dark.png#only-dark)

For example, the CPE check sweep can finish successfully while some package registries could not be read. Its note can say `registry reads not ok: 3 HTTP 401, 1 version list unreadable`. These reads were skipped; the successful status means the sweep itself completed.

### System health indicators {#system-health-indicators}

Above the summary cards the page can show these banners and cards. The first two appear only when there is something to report:

- A red banner when best-effort audit events were not recorded in the last hours, with the latest one named. Critical state changes are audited in the same transaction and fail as a whole instead of appearing here.
- **OpenRouter paused — quota exhausted.** and **Google AI Studio paused — quota exhausted.**: shown while that AI provider is in its quota cooldown. Its calls are skipped until the time shown. AI review keeps running through the other provider when it is configured, and is fully paused when both are in cooldown.
- **Settings encryption key** (administrators only): whether the environment holds a key for the secret settings, and how many of them are encrypted, not yet encrypted or cannot be read. See [Encrypted secret settings](#encrypted-settings).
- **Database connections**: how many connection slots are in use out of the total, how many come from this application, and the pool ceiling. A warning line appears when the server is close to its limit.
- **Scheduler**: whether the scheduler runs in its own process or in a web worker, with its host, process, leader-since time and last watchdog tick. **No scheduler is running** means no scheduled job runs, notifications included.
- **Sign-in**: **Sign-in works**, **Sign-in probe failed** or **No probe result yet**, the identity provider hint that **Continue** sends, the number of successful sign-ins in the last hours, and failed sign-in callbacks by class.
- **Scanner data updater**: whether the CronJob that fills the scanner database volume (`scanner-data-updater`, in the runner namespace) keeps it fresh. In Scan runners dispatch mode it shows instead the age of the oldest scanner data the online runners report (**Updating**, **Stale** or **Unknown**). In Direct mode the label is **Updating** when the CronJob last succeeded within 36 hours and **Stale** when it last succeeded longer ago (look at its last Job in the runner namespace). The other labels are **Never succeeded**, **Suspended**, **Not found**, **Not configured** (no scanner database volume is set, so no updater is expected) and **Unknown** (the dispatcher may not read CronJobs, or the Kubernetes API gave no readable answer). The sentence under the label says when the CronJob last succeeded. The card only reads; it changes nothing.
- **Scan runners** (only in Scan runners dispatch mode): the runners by state (**Online**, **Offline**, **Stale**, **Never contacted**, **Paused**), **Jobs in the hands of runners**, **Scans waiting for a runner**, and a warning when scans wait while no runner is online. Administrators also get **Manage runners**. See [Scan runners](scan-runners.md).
- **CI uploads**: how many calls of the CI upload API were refused in the last 24 hours. **Projects and scanners with a problem** opens [CI upload health](../scans/ci-upload-health.md).
- **Maven parents missing in scans** (only when recent scans name any): parent POMs and BOMs that scans of the last 30 days did not have. **Copy as seed line** copies them for the seed list of the scanner data updater.
- **Delivery queue**: per destination, the messages that are **Pending**, **Processing**, **Failed** or **Dead letter**, the age of the oldest pending one, and **Healthy**, **Needs attention** or **No consumer**.

### Encrypted secret settings {#encrypted-settings}

The dashboard can read a secret setting that is stored encrypted, under the key in the environment variable `SETTINGS_ENCRYPTION_KEY` (64 hexadecimal characters). This version encrypts nothing by itself: a value is encrypted only when you run the command `seal` below.

<!-- in-app-only -->
How to make the key and where to keep it: [Settings encryption key](../install/installation-guide.md#settings-encryption-key).
<!-- /in-app-only -->

The **Settings encryption key** card shows **Key present** with the key ID, **No key set** or **Key is malformed**, then the counts **Encrypted**, **Not yet encrypted**, **Cannot be read** and **Encrypted with the previous key**, and the names of the settings not yet encrypted or unreadable. It never shows a value.

A setting that cannot be read (no key, another key or a damaged value) behaves as not set, and what needs it stops with a fixed message. Restore the key it was saved with, or delete the value with `forget` and enter it again.

The command `flask settings-secrets` runs where the application's environment is, with the scheduler and the migrations off:

```
DISABLE_SCHEDULER=1 SKIP_MIGRATIONS=1 flask --app app settings-secrets status
```

<!-- in-app-only -->
In the Docker Compose installation, load the secret values first, from the directory `deploy/compose`:

```
docker compose exec -e DISABLE_SCHEDULER=1 -e SKIP_MIGRATIONS=1 web sh -c 'set -a; . /run/dashboard-secrets/env; flask --app app settings-secrets status'
```
<!-- /in-app-only -->

| Command | What it does |
|---|---|
| `status` | Shows the state of the key and the previous key, the same counts as the card, and the names of the pending and unreadable settings. Changes nothing. |
| `seal` | Encrypts the secret settings stored as plain text, and encrypts again with the current key those of the previous key (`SETTINGS_ENCRYPTION_KEY_PREVIOUS`). Needs a key. |
| `unseal` | Writes every encrypted setting that can be read back as plain text. Run it before you go back to a version older than 0.9.13, which cannot read encrypted settings. |
| `forget <name>` or `forget --all-unreadable` | Deletes encrypted settings that cannot be read, so that they can be entered again. A setting that can be read is refused. |

`seal`, `unseal` and `forget` take `--dry-run`, which lists what would change and changes nothing. Each command that changes something writes one audit entry with the names of the settings, never a value. The output holds names and counts only. The exit codes are 0 (done, or nothing to do), 1 (refused or not complete), 2 (the command line is not valid) and 3 (unexpected failure).

## Audit log {#audit-log}

The **Audit log** is the record of user actions and system events. It lists 100 events per page, newest first.

![The audit log with its filters and the list of recorded events](../img/administration/audit-log.png#only-light)
![The audit log with its filters and the list of recorded events](../img/administration/audit-log-dark.png#only-dark)

### Filtering audit events {#filtering-audit-events}

1. Open **Administration** › **Audit log**.
2. Use the filter bar. Some filters sit under **Advanced**. They combine:
    - **User Name / Email**: search by user.
    - **Action**: pick one of the actions that occur in the log.
    - **Actor Type**: **Human** (a signed-in person), **API Token** (a token), **System** (a scheduled job or other automatic process) or **Anonymous**.
    - **From Date (UTC)** and **To Date (UTC)**: limit the results to a date range.
    - **API Key ID, Prefix or Name**: find events made with one API token.
    - **Target type** (a list) and **Target ID**: find events on one object, for example `finding` and its number.
    - **Project (ID or name)** and **Environment ID**: find events on one Project or Environment.
    - **Detail Search**: search words in the event detail.
3. Select **Filter**. While filters are active, **Clear** removes them; the counter shows how many records match.

### Viewing event details and exporting {#event-details-and-export}

- The table lists **Timestamp** (Turkey time, UTC+03:00), **User**, **Role**, **Action**, **Target** and **Detail** for every event.
- A **Target** with a page of its own is a link.
- Select **Details** on a row to open the event: its ID, time, action, actor type, actor, source IP, target and **Full detail**. In **Full detail**, finding, Project, Risk Acceptance, manual scan and issue rule numbers, CVE, GHSA and CWE identifiers and web addresses are links. For review cases and scan imports a **Current linked context** section links to the current records; the recorded event stays the historical source.
- **Export CSV** downloads the currently filtered events, up to the newest 50,000. A cut-off file has `_TRUNCATED` in its name. Cells are protected against spreadsheet formula injection, and the export itself is written to the audit log.

## Retroactive actions {#retroactive-actions}

An automatic decision (such as AI false positives or automatic risk acceptance rules) normally acts on new findings or on its own schedule. **Retroactive actions** runs it over the findings that existed before it was turned on. Preview first: nothing changes until you apply what the preview shows, and every run can be undone.

![The retroactive actions page with the list of actions and their previews](../img/administration/retro.png#only-light)
![The retroactive actions page with the list of actions and their previews](../img/administration/retro-dark.png#only-dark)

### Previewing an action {#previewing-an-action}

1. Open **Operations** › **Retroactive actions**.
2. Find the card for the decision. There is one card each for **AI false positives**, **Auto risk acceptance rules**, **Longer SLA deadlines**, **Findings on the package the advisory names**, **Kernel CVEs on linux-libc-dev in container images**, **CVEs named only in other ecosystems (cross-ecosystem candidates)**, **CVEs matched through a CPE made up from a pip extras name (Dependency-Check)**, **Critical findings for known malicious packages**, **Inventory Watch: findings from the kept component lists** and **Content check closures whose scanned file is not the scanner's name**. Each card shows how its decision runs today, for example **Live: new reviews only**.
3. Select **Preview**.
4. The same decision logic the live path uses runs over the candidate findings. No finding is written.
5. Review the result:
    - how many findings would change, out of how many evaluated;
    - the settings the preview used (**With these settings:**);
    - **Not changed, and why**, a table of reasons;
    - **Sample of the findings that would change**.

In the **Inventory Watch** card, the sample shows the severity the first eligible target for each package would receive. If no rating is available, it shows **Medium (unrated)**. A sample with no severity shows **—**. Previewing opens no findings.

A preview can be applied for 15 minutes. After that, or when the settings it used have changed, the card says so and you preview again. The card for derived findings is preview-only while derived findings are switched off (**Settings** › **Advisory**); turn them on and preview again to apply. The same holds for the malicious packages card while its findings are off. While Inventory Watch is off, its card applies only to a Project or an Environment you choose on it, as a pilot.

### Applying an action {#applying-an-action}

1. On the card, find the field labelled **Type 12 to apply to these findings** (with your count in place of 12).
2. Type the number of findings the preview shows.
3. Select **Apply**.
4. The run continues in the background in batches. Each finding is decided again just before it changes; one that changed since the preview is skipped and counted under **Skipped**.
5. The history table shows the run as **Applying**, then **Applied** (or **Stopped** if it ended early), with **Changed**, **Skipped** and **Failed** counts.

Only one run per card can be active at a time; **Preview** and **Apply** are disabled meanwhile.

### Undoing an applied run {#undoing-an-applied-run}

A run that still has applied findings can be reversed:

1. Find the run in the history table at the bottom of the card.
2. Select **Undo 5** (the number is how many findings are left to undo; yours will differ).
3. The run's changes are reversed. A finding a person changed after the run is left as it is; the history shows it as kept.
4. Undo has no time limit.

The **Awaiting-fix acceptance** card has no preview here: the awaiting-fix sweep already goes over existing findings every night, and the card links to its own page to run it now.

## See also {#see-also}

- [Manage users and authentication](users-and-authentication.md)
- [Settings reference](settings.md)
- [Automatic risk rules and awaiting-fix acceptance](../governance/automatic-risk-rules.md)
