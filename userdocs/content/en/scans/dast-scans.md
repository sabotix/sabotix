---
title: DAST scans
type: how-to
audience: [developer, maintainer, owner, sec_admin, admin]
verified: 0.9.10
updated: 2026-12-10
endpoints:
  - manual_scans.run_dast_form
  - manual_scans.run_dast_submit
  - manual_scans.preview_dast
  - manual_scans.schedules
settings: []
enabled_by:
---

# DAST scans {#dast-scans}

Run a saved DAST scan definition from the dashboard, once or on a schedule. To scan a repository instead, see [Manual scans](manual-scans.md).

## Running a DAST scan {#dast-run}

A DAST scan scans a saved web address with ZAP, from Sabotix's own scan runner. It starts from a [DAST scan definition](scan-definitions.md#dast-definitions), so no branch is asked. An API definition runs the same way; see [API scans](dast-api-scans.md).

### Before you start {#dast-before-you-start}

- Starting a DAST scan needs the `maintainer` or `owner` level on the project, or the `admin` or `sec_admin` role. A `developer` can start repository scans but not this one: the **Web address (DAST)** section, **Run now** and **Schedule** are hidden, and the run page is refused.
- An administrator must have set up ZAP for the installation: the ZAP image under **Settings › Scans › Runner › ZAP image** (pinned by digest: one reference ending in `@sha256:...`, or a tag with **ZAP image digest** below it; empty keeps platform DAST off) and ZAP added under **Settings › Scans › Scanner selection › Enabled scanners**, and **Enable Scans** must be on. With **Scan dispatch** set to **Scan runners**, a [scan runner](../administration/scan-runners.md) with the `dast` tag that has ZAP is needed too, and the ZAP image only when that runner does not run scans in its own container. Only an `admin` changes it, and each change is written to the audit log. Until ZAP is set up, DAST scan definitions can be saved and nothing runs: the run page says so, its **Run scan** button is disabled, and the **ZAP image** row of **Scan readiness** is blocked. The row names what is missing: no pinned ZAP image, or ZAP not among the enabled scanners.
- The **DAST hosts** row shows whether the host list allows the definition's saved address. Ready reads, for example, "The host app.example.com is on the DAST host list."; a warning says which part is missing: the host, its port, https or the active-scan permission. See [Hosts](../integrations/dast-routing.md#hosts).
- One scan runs per Environment at a time, and one DAST scan per host across the installation. A second scan of the same host is refused.

### Starting one {#dast-start}

1. Open **Scans › Run scan**. Above the repository form, the **Web address (DAST)** section lists the DAST scan definitions you may start, with their Environment, **Target** and **Mode**. An active one is in red.
2. Select **Run now** on a row. The **Run DAST scan** page shows the saved **Target**, the **Stream**, the **Spider** time, the **Last run**, the **Last import** and the **DAST routing** rules of the Product that match the host. Select **Run scan**.

The scan opens on its own page, see [Following a scan](following-scans.md#job-detail). It shows the target, the stream, the mode, the visited URLs, the routing and, to maintainers, ZAP's HTML report.

### Scanning another address once {#dast-override}

Open **Override for this run**, change **Web address for this run** and select **Check the effect**. The page says what the run will do before anything starts. The mode and the spider time stay the definition's: an active scan is a saved, confirmed choice, never a run-time option. An active definition cannot be pointed at another host, nor can an API definition (its document belongs to the saved host), and the new address must pass the host list. There are three cases:

- **The same address.** The page says "This run belongs to the stream DAST dast-dev. Findings the scan does not see again are closed." This is the one case that closes findings, and only when the scan completes and writes its list of visited URLs.
- **The same host, another path.** The run belongs to the saved stream. ZAP starts from that address and may follow links across the whole host, so the scan is not limited to that path. Nothing is closed; the findings of the saved address stay as they are.
- **Another host.** The run does not belong to the saved stream. Its findings open in a separate stream, titled with "(ad hoc)" after the definition's, and nothing of the saved stream changes.

The override is not saved. To keep it, tick **Update the definition**, shown to maintainers, owners, `admin` and `sec_admin` only. The definition is saved first as a new version with the new address (the host list is checked and the change is audited), and the run then belongs to its stream as the first case. Select **Run with the override** to start.

Whatever the case, a run that fails, stops, or writes no list of visited URLs closes nothing. The scan page says so.

## Scheduling a DAST scan {#dast-schedule}

A schedule can run a DAST scan definition. Select **Schedule** on the definition's row on **Scan definitions**, or open **Scans › Schedules**, choose the Project, then **A saved scan definition**, and pick the definition under **Use saved definition**. The row shows **Schedule** and **Run now** only to those who may start a DAST scan and only once ZAP is set up; before that it names what is missing. The Project needs no repository: a Project with a DAST scan definition is offered.

- The definition runs in its own Environment, against its saved web address, without a repository or a branch. A schedule never overrides the address.
- **Time** is the scan window: the scan is queued at that time, with the **Cadence** and weekday you choose, as for any [schedule](manual-scans.md#schedules). A Project has one schedule.
- An active definition shows in red on the form and in the table.
- The host list and the one-scan-per-host limit are checked at every run, and again when the scan starts. A run the checks refuse is not queued, and the schedule shows the reason, for example when the host was removed from the list or another scan of the host is running.

## See also {#see-also}

- [Manual scans](manual-scans.md)
- [Scan definitions](scan-definitions.md)
- [Scanning an API from an OpenAPI document](dast-api-scans.md)
- [Calling a saved DAST scan from CI](dast-from-ci.md)
- [Following a scan](following-scans.md)
