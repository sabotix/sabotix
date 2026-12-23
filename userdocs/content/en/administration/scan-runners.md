---
title: Manage scan runners
type: how-to
audience: [admin]
verified: 0.9.12
updated: 2026-12-22
endpoints:
  - scan_runners.list_runners
  - scan_runners.new_runner
  - scan_runners.edit_runner
  - scan_runners.pause_runner
  - scan_runners.resume_runner
  - scan_runners.reset_runner_token
  - scan_runners.delete_runner
settings:
  - MANUAL_SCAN_DISPATCH_MODE
enabled_by:
---

# Manage scan runners

Register and install the scan runners of this installation, choose who starts scans, and read what the dashboard says about a runner and the scans it holds.

## What a scan runner is {#what-a-runner-is}

A scan runner is a program that asks this application for a queued scan, runs the scanners on its own machine and sends the log and the reports back. The runner opens every connection; the dashboard never connects to it.

- Every runner belongs to the installation. There are no Product runners or Project runners, and no Product or Project page lists runners.
- A runner is created by an administrator, or by the operator of the installation with a command. It then holds a token that identifies it to the dashboard.
- A runner is handed a scan only when it can run it. The dashboard decides by tags and by what the runner reported it can run.

How a scan is routed to a runner:

- **Tags.** A DAST scan needs the tag `dast`. A scan that needs the build sandbox (for example one with Dependency-Check) needs the tag `build-sandbox`; a runner that runs scanners as processes inside its own container never counts as having it. Every other scan has no tag, and goes to a runner that has **Run jobs that have no tag** ticked.
- **Scanners.** Every scanner of the scan must be one the runner reported. A runner reports only the scanners it can run as it is configured.
- **Scanner data.** A scan that reads its scanner databases from a volume or from the intel feed goes only to a runner that reports it reads the scanner data from a volume. When a runner reports which scanner data it holds, a scan that reads data from it goes to it only if it holds all of that scan's data: OSV-Scanner reads the OSV data, Trivy both Trivy databases, Grype its database, Dependency-Check its database. Only whether the data is there counts, not its age. A runner that reports nothing about its data is routed as before.
- **Supplied files.** A scan that needs something the runner has to supply itself, such as the feed registry login or local Semgrep rules, goes only to a runner that reports it supplies it.
- **Order.** Among the scans a runner may take, the oldest goes first.

A scan that no runner can take waits in the queue.

## Before you start {#before-you-start}

- Only the `admin` role opens **Settings › Runners** and manages runners. Every other role, security administrators included, is refused with HTTP 403, even for the list.
- Runners take scans only in the **Scan runners** dispatch mode (next section) and while scanning is enabled. A paused runner and a locked licence also give no scan.

<!-- in-app-only -->
To start a runner program, see [Install a scan runner](install-scan-runner.md).
<!-- /in-app-only -->

## Choose who starts scans {#dispatch-mode}

**Settings › Scans › Runner › Scan dispatch** has two choices. Only an administrator changes it.

- **Direct (Kubernetes Job)**, the default: this application starts each scan as a Kubernetes Job. No runner is given a scan, whatever it reports.
- **Scan runners**: registered runners fetch the scans and this application starts none itself.

One path hands out scans at a time. A change applies to the next scan handed out. A scan that is already running ends on the path it started on, and a scan that is tried again goes by the mode at that time. **Scans running at once** limits both paths together.

In the **Scan runners** mode the Kubernetes setup rows (runner namespace, callback, runner image and Kubernetes API) are not on **Scan readiness**, and the setup warnings about the callback address and the runner image do not appear: runners need none of them. A **Scan runner** row takes their place.

## Create a runner {#create-a-runner}

1. Open **Settings › Runners**.
2. Select **Create a runner**.
3. Fill in the form:
    - **Name**: up to 100 characters. It need not be unique.
    - **Tags**: separate them with spaces or commas. At most 20; each is 1 to 32 characters, lowercase letters, digits, `_` and `-`, starting with a letter or digit. Leave it empty for a general runner.
    - **Run jobs that have no tag**: ticked at first. Untick it for a runner that serves only scans that ask for one of its tags.
4. Select **Create the runner**.

The next page, **Runner token**, shows the token of the new runner.

## Store the token safely {#store-the-token}

- The token is shown once, on that page. The dashboard keeps only a fingerprint, so it cannot show it again. If it is lost, reset the token.
- Copy it with **Copy** and put it in the runner's configuration.
- Do not reload the page: the browser would send the form again and make another runner, or after a reset another token.
- A runner token is not an API token. It identifies a runner to the dashboard and does nothing else.

## Read the list {#the-list}

**Settings › Runners** lists the runners that are not deleted, newest first. Each row has:

- **Name**, and under it the first characters of the token after **Token**.
- **Tags**, and whether the runner also takes untagged scans (**Also runs jobs without a tag** or **Runs only jobs with its tags**).
- **Status**, with a **Paused** chip when the runner is paused.
- **Last contact**: how long ago, or **Never**.
- **Reported by the runner**: the executor, version, platform and scanners with their versions, as the runner said them. **Nothing reported yet** before its first contact.
- **Jobs in its hands**: the scans it holds that are being handed over, running or being imported.
- **Created**: by whom and when.
- **Actions**.

The status is worked out from the last contact; nothing is stored:

| Status | Meaning |
|---|---|
| **Online** | It contacted the dashboard in the last minute. |
| **Offline** | No contact for more than a minute, and up to 7 days. |
| **Stale** | No contact for more than 7 days. A runner that never made contact and was created more than 7 days ago is also **Stale**. |
| **Never contacted** | It has not contacted the dashboard yet. |

## Change, pause and resume a runner {#edit-pause-resume}

- **Edit** opens the form for the name, the tags and **Run jobs that have no tag**. Save with **Save changes**. A change applies to the next scan the runner asks for.
- **Pause** keeps the runner connected and gives it no new scan. The scans it already holds go on. **Resume** gives it scans again.

## Reset the token {#reset-the-token}

Reset a token when it may have leaked or is lost.

1. In the list, select **Reset token** on the runner's row.
2. Read the confirmation and select **Reset the token**.
3. Copy the new token from **Runner token** and put it in the runner's configuration.

The old token stops working at once, so the runner cannot take another scan until it has the new one. A scan it already holds uses its own credential and is not affected. A runner can also ask for a new token itself; the audit log records that as a system event.

## Delete a runner {#delete-a-runner}

1. In the list, select **Delete** on the runner's row.
2. The confirmation says how many scans the runner holds now. Select **Delete the runner**.

The token stops working at once and the runner leaves the list. A scan it already holds keeps its own credential and can finish; cancel the scan from its page if you want it stopped. Past scans keep the runner's name, and the scan page marks it **deleted**. A deleted runner cannot be brought back: create a new one.

## What the scan pages say {#scan-pages}

In the **Scan runners** mode, **Scan readiness** on the Run scan pages has a **Scan runner** row. A **blocked** row blocks the card; a warning leaves it ready. Only runners that are not paused count.

| What the row says | Row | What to do |
|---|---|---|
| A scan runner is online and can take this scan. | ready | Nothing. |
| No scan runner is online. A scan waits in the queue until one connects. | warning | Check that a scan runner is running and can reach this application. |
| No scan runner exists. | blocked | Create a scan runner. |
| Every scan runner is paused. | blocked | Resume a scan runner. |
| No online scan runner takes untagged scans. | blocked | Change the tags of a runner, or create one that fits. |
| No online scan runner carries the dast tag. | blocked | The same, for a DAST scan. |
| No online scan runner has an enabled scanner. | blocked | Use a scan runner that carries the scanner. |
| No online scan runner has ZAP. | blocked | The same, for a DAST scan. |
| The scanner data is kept on a volume or in the intel feed here, and no online scan runner reports access to it. | blocked | Use a scan runner that can read the scanner data volume. |

Beside a ready **Scan runner** row, a **Scanners on runners** row (always a warning) names each enabled scanner whose scans no online runner would take: "No online scan runner holds the scanner data of …" when a runner has the scanner but no runner holds its data, "No online scan runner has …" when no runner has it. A scan with such a scanner waits in the queue. Keep that data on a runner (the list of scanners in the runner's own configuration, or the scanner data updater for a volume), or turn the scanner off.

An administrator also sees the link **Open Runners** under a row that is not ready.

The page of a scan that went through a runner shows:

- **Scan runner**: its name, with **deleted** when it was deleted, and **Open Runners** for an administrator.
- **Handed over**: when the scan was given to the runner.
- **Runner failure**: when the runner reported that the scan failed, one of a few fixed sentences, such as "A step of this scan ended with an error." or "The scan ran past its time limit on the runner and was stopped." The page never shows text the runner wrote itself.

A queued scan, or one that failed and has attempts left, shows **Waiting for a runner** with the reason, and **Waits until** with the time it stops waiting. The reason is the first of these that applies:

1. No scan runner is online. This scan waits until one connects.
2. No online scan runner carries the tag this scan needs, or No online scan runner takes untagged scans.
3. No online scan runner has the scanner this scan needs, and the scanners are named.
4. This scan reads scanner data from a volume or the intel feed, and no online scan runner reports access to it.
5. No online scan runner holds the scanner data this scan needs, and the scanners are named. A runner that keeps its own data and leaves a scanner out because that data is missing gets this reason too.
6. A scan runner is expected to take this scan.

If no runner takes the scan before the time shown, it ends as timed out with "No runner took this scan before its deadline."

## When a runner goes away {#runner-gone}

A runner holds a scan by a lease. The lease is 60 seconds at first, and the runner confirms it with its first state report. Every state report, log chunk and report upload the dashboard accepts moves it to 120 seconds from then, and the runner reports at least every 30 seconds.

- **The runner never confirmed.** The answer that handed it the scan may have been lost. When the lease runs out the scan returns to the queue for the next runner. The attempt is given back, up to two times for a scan. The scan page says "No runner confirmed that it started this scan; it waits for a runner again."
- **The runner stopped in the middle.** When the lease of a confirmed runner runs out, the attempt ends as failed with "The runner stopped reporting." The attempt counts. When attempts are left the scan is queued again and any suitable runner takes it as the next attempt; otherwise it is not tried again. Reports already delivered stay.
- **The runner comes back late.** Its calls for the old attempt are refused and it stops the scan.
- **The dashboard restarts.** For the first 120 seconds of a new process no lease counts as expired, so a healthy runner that could not reach the dashboard is not given up.
- **Someone cancels the scan.** The runner is told on its next call, stops, and the scan is cancelled. If the runner does not answer, the scan is cancelled when its lease runs out. A queued scan that no runner took is cancelled at once.

## Audit entries {#audit}

Every change is written to the [audit log](job-health-and-audit.md#audit-log) in the same transaction as the change. The **Action** filter lists the names with spaces and capitals, for example "Scan Runner Created". The token is never written, only its first 12 characters.

| Action | Written when | Actor |
|---|---|---|
| `scan_runner_created` | A runner is created: name, tags, whether it takes untagged scans, token prefix. | The administrator, or the first-start command of an installation |
| `scan_runner_updated` | A runner is changed, paused or resumed: the fields that changed. Nothing is written when nothing changed. | The administrator |
| `scan_runner_token_reset` | A token is reset: old and new prefix. | The administrator, the runner itself, or the first-start command |
| `scan_runner_deleted` | A runner is deleted: name and the number of scans in its hands. | The administrator |
| `scan_runner_registered` | A runner makes its first contact: its system id, version, executor and address. | The system |
| `manual_scan_leased` | A scan is handed to a runner: runner, system id, address and attempt. | The system |

## See also {#see-also}

- [Manual scans](../scans/manual-scans.md)
- [Following a scan](../scans/following-scans.md)
- [Job health, audit log, and retroactive actions](job-health-and-audit.md)
