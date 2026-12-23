---
title: Following a scan
type: how-to
audience: [maintainer, owner, sec_admin, admin]
verified: 0.9.12
updated: 2026-12-10
endpoints:
  - manual_scans.list_jobs
  - manual_scans.job_detail
settings:
  - MANUAL_SCAN_SCANNER_DB_VOLUME
enabled_by: MANUAL_SCAN_ENABLED
---

# Following a scan

Follow a manual scan from the queue to its end: the scan history, the scan page with its stages and runner log, the reason a scan failed, how to retry it, and when a whole-repository scan closes findings it no longer reports. To start a scan, see [Manual scans](manual-scans.md).

## Before you start {#before-you-start}

- **Scans › Scan history** lists the scans of the projects you can see. Cancelling and retrying a scan and reading the runner log need the maintainer or owner level on the project, or the `admin` or `sec_admin` role.
- An administrator must have set scans up and turned them on, as described in [Manual scans](manual-scans.md#before-you-start).

## Monitoring scan history {#history}

1. Open **Scans › Scan history**.
2. The table lists each scan with its Environment, ref and commit, scanners, status, who requested it and the time.
3. Filter by **Status** (Queued, Dispatching, Running, Importing, Succeeded, Partial success, Failed, Timed out, Cancelled, Dead letter) or **Environment** (a search box over the environments of the scans you can see, named by their project), then **Apply**. **Open** shows a scan's page.

## Inspecting job details, logs, and diagnostics {#job-detail}

1. Open a scan from **Scans › Scan history**. The page does not reload: it follows an active scan every two seconds (every five while it is queued) and stops when the scan ends. **Refresh** fetches once more.

    ![A finished scan's page: the stages, the runner log and the cards below](../img/scans/job-detail.png#only-light)
    ![A finished scan's page: the stages, the runner log and the cards below](../img/scans/job-detail-dark.png#only-dark)
2. **Stages** lists Checkout, each scanner and Upload & import with its state, start time and duration; a scanner row says what it delivered ("Delivered · 12 new, 1 closed → Import #811"). Select a stage to jump to it in the log, or **Only this stage** to show it alone.
3. **Runner log** is one stream for every stage (maintainer or higher; others see the stages only). **Follow** keeps the newest line in view; scrolling up pauses it, and **new lines** or the End key resumes. Press **/** to search; **Copy** and **Download** sit beside it.
4. The **Timeline**, the **Finding summary** and the scanner cards below update on their own; a scanner card shows its exit code, versions and delivered reports.
5. A scan that **fails** shows its stage in red with the reason (a clone or image pull failure, out of memory, the scanner's exit code). A scan that was **cancelled** or **timed out** shows the stage it stopped in grey ("Stopped at 10:03 by a@b (reason)", "Timed out at 10:03"), not as a failure.
6. While a scan runs, **Cancel scan** stops it (a reason is optional; findings already imported stay). A scan that is Failed, Timed out or Dead letter has **Retry scan**, which starts a fresh attempt and keeps the earlier attempts' history.
7. A scan that used build SCA (**Enable build SCA** in [Manual scans](manual-scans.md#before-you-start)) also shows **Build resolution**: the Maven or Gradle modules the build sandbox resolved, and why it skipped each other one. A module the registry gave no answer for, or left unchecked because the repository has too many modules, counts as "could not be checked against the registry". Then the task's **Delivered** chip turns amber and the build is not shown as complete: an artifact with the module's coordinates may not have been scanned, so a missing finding does not mean the module is clean.

When the job's project has no notification recipients, a warning band at the top notes that new findings from the scan are not emailed; maintainers and higher get a link to the project's **Notification Settings**.

### A DAST scan {#dast-scan}

The page of a DAST scan (a saved web address or API scan the platform ran) describes the target instead of a repository, ref and scope: **Mode** (passive, or active with a warning), **Target**, **API document** for an API scan, **Stream**, **Scan login** with its authentication result, **Override**, **Visited URLs** (maintainer or higher can **Download the list**), **Closing** (whether findings the run did not see again were closed), **DAST routing** (per project: opened, closed and kept open) and **HTML report**. How to set these up is in [Scan definitions](scan-definitions.md#dast-definitions) and [Scanning an API](dast-api-scans.md).

### A scan that stopped with exit code 78 {#osv-no-database}

The OSV-Scanner card shows exit code 78 and the reason "OSV-Scanner was not started (exit code 78)". The runner refused an offline OSV scan because the scanner database volume holds no OSV database (it would read as clean): **Offline scanner databases** (`MANUAL_SCAN_SCANNER_DB_VOLUME`) is set but the volume is empty or not filled yet.

1. Check the volume is the one that holds the scanner databases (**Settings › Scans › Runner › Offline scanner databases**).
2. Fill it: run the scanner data updater. On **Job health**, the **Scanner data updater** card shows when the updater last succeeded (see [Job health](../administration/job-health-and-audit.md#job-health)).
3. Select **Retry scan** on the failed scan.

### A scan marked incomplete {#maven-incomplete}

A Trivy card can show **Delivered** with a warning chip and this note: "Incomplete scan: Trivy could not determine the version of some Maven dependencies (reported N times), so those dependencies and their child dependencies were not checked." The report is imported and its findings are real, but a scan with no findings here is not a clean result.

This happens when Trivy runs offline (the scanner database volume is read, or the intel feed is on). Offline, Trivy cannot resolve a Maven dependency whose version comes from a parent POM or an imported BOM, such as `spring-boot-starter-parent`, so it skips it and the ones below it. Check those another way, for example with a pipeline scan that resolves the build.

When the volume also holds a Maven repository, the card lists the parent POMs and BOMs it lacks. Administrators can select **Copy as seed line**, add the line to the updater's Maven seed list, let the updater run, and scan again. Add only coordinates you recognise.

## Closing findings on full scans {#closing-findings}

A successful whole-repository scan (with the scope left blank, not cancelled or timed out, and its report parsed cleanly) closes the open findings in its scan stream that it no longer reports, like any scan stream. Findings closed by the scan appear in the **Finding summary** and on each delivered report row.

Not every run closes findings:

- A scoped scan (with subdirectories entered in **Scope**) imports what it found without closing findings elsewhere in the repository.
- A run that fails, is cancelled, times out, or produces an incomplete report closes nothing.
- A Trivy run closes only findings in the scanner classes it ran, so a vulnerability scan leaves licence, secret and misconfiguration findings open.
- A Semgrep run closes only findings of rules it had. Findings of rules it did not have stay open, because it did not look for them, and the **Finding summary** says how many. This happens after a change of rule set, when a rule was removed from a rule set, and for rules that a severity limit in a scan definition leaves out. To close such findings, scan once with the earlier rule set after the fix, or set their status yourself. Findings of a rule listed in **Suppressed Semgrep rule IDs** may close.
- Findings removed from a run by exclusions or a scan definition are no longer reported and close on the next successful whole-repository run; a finding seen again in a later run reopens.

## See also {#see-also}

- [Manual scans](manual-scans.md)
- [Findings workbench](../findings/workbench.md)
