---
title: Scan definitions
type: how-to
audience: [viewer, developer, maintainer, owner, sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - scan_definitions.project_definitions
  - scan_definitions.new_definition
  - scan_definitions.edit_definition
  - scan_definitions.definition_history
  - manual_scans.run_scan_form
  - manual_scans.run_dast_form
  - manual_scans.schedules
  - manual_scans.job_detail
settings: []
enabled_by:
---

# Scan definitions

Save how a project is scanned once, then run it, schedule it or call it from CI by its name.

A scan definition holds one scanner and what that scanner runs with: the scope, what it leaves out, its options and
any extra arguments. A manual scan, a schedule and a CI scan can all run the same definition, so every run of it scans
the same way.

A scan of a web address, which ZAP runs from Sabotix itself, is saved the same way, as a [DAST scan definition](#dast-definitions).

![The scan definitions of a project](../img/scans/scan-definitions.png#only-light)
![The scan definitions of a project](../img/scans/scan-definitions-dark.png#only-dark)

## Before you start

- Everyone who can open the project can read its definitions, when each one last ran and when it runs next.
- Creating, changing and scheduling a definition needs the `maintainer` or `owner` level on the project, or
  the `sec_admin` or `admin` role. **Run now** is also open to the `developer` level, except for a DAST scan definition, which only those who may schedule it can start. Anyone else sees the list without
  the buttons.
- Running a definition needs manual scans to be set up, as for any [manual scan](manual-scans.md).

## Create a definition {#create}

1. Open the project, then **Scan** › **Scan definitions**.
2. Select **New scan definition** and pick the scanner. Its options make the form; a definition cannot change its
   scanner later.
3. Give it a name. Letters, digits, dot, underscore and hyphen; a CI scan names the definition by it.
4. Fill in what you need: **Scope paths**, the scanner's options and **Extra arguments**. Leave a field blank to use
   the installation's default.
5. Leave **Environment** at **All environments**, or bind the definition to one environment.
6. Select **Save scan definition**.

The **Scan** menu on the project page shows how many definitions the project can run now: its own turned-on
definitions and the turned-on templates of its product that it has not overridden or turned off.

### Trivy directory exclusions {#trivy-skip-dirs}

By default, a repository Trivy scan skips test directories matching `**/tests`, `**/test` and `**/*.Tests` (container image scans with **Trivy Image** do not use these patterns).

- **Skipped directories** adds repository-relative directories to skip alongside those defaults.
- **Extra arguments** allows `--skip-dirs` with glob patterns or paths inside the repository (for example `--skip-dirs` and `**/vendor` on separate lines, or `--skip-dirs=**/vendor`). When a Trivy definition passes its own `--skip-dirs` in **Extra arguments**, those patterns replace the default test-directory patterns. Paths outside the repository and `..` segments are refused.

## Run and schedule a definition {#run-and-schedule}

Each row of the list has two buttons:

- **Run now** opens **Run scan** with the definition already chosen and shown read only. For a DAST scan definition it opens the [DAST run page](dast-scans.md#dast-run). Choose the environment, if
  the project has more than one and the definition is not bound to one, and the branch, then select **Run now**. To
  run with other settings instead, select **Run without this definition**.
- **Schedule** opens **Scan schedules** with the definition chosen. Set the cadence and the time, then select
  **Save schedule**. A definition bound to one environment has no **Schedule** button, except a DAST scan definition, which is scheduled in its own environment, see [Scheduling a DAST scan](dast-scans.md#dast-schedule).

The list also shows, for each definition:

- **Last run**: the status of its latest scan in this project, linked to that scan, and its date.
- **Next run**: when the project's schedule runs it next, or a dash.

## DAST scan definitions {#dast-definitions}

A DAST scan definition holds one web address for ZAP to scan from Sabotix's own scan runner. It has no repository, no branch and no scope paths, and it is bound to one Environment. Saving one needs the `maintainer` or `owner` level on the project, or the `sec_admin` or `admin` role; a `developer` cannot save or start it. Running it needs an administrator to have set up ZAP: with **Scan dispatch** set to **Direct (Kubernetes Job)**, the **ZAP image** under **Settings › Scans › Runner**; with **Scan runners**, a runner with the `dast` tag that has ZAP, see [Scan runners](../administration/scan-runners.md). See also [Running a DAST scan](dast-scans.md#dast-run).

**Before you save one**, the host of the web address must be on the DAST host list of the project's Product or on the installation-wide list. A maintainer cannot add a host: ask an owner of the Product to list it on the **Hosts** tab, see [Hosts](../integrations/dast-routing.md#hosts). Without it the form refuses the address with the Product's name and where to add the host.

1. Make sure the project has an Environment for the address. It needs no repository, so an Environment with an empty repository address, for example one named `dast-production`, is fine. A project with no Environment says so on the form: create one first.
2. Open the project, then **Scan** › **Scan definitions**, and select **New scan definition**. Pick the scanner ZAP.
3. Give it a name, as for any definition.
4. Fill in the form:
    - **Environment**: required. The web address belongs to this Environment and to nothing else.
    - **Web address to scan**: `http://` or `https://` and a DNS name, with a port and a path if you need them. No IP address, no name of the local machine, no user name or password, no query string.
    - **Spider time (minutes)**: how long ZAP follows links from the address before it reports, 1 to 30. Blank is 5. The spider time plus 10 minutes for the passive scan must fit the installation's scan time limit, or the definition is refused. It does not apply to an [API scan](#dast-api).
    - **Mode**: **Passive** or **Active**, see below.
    - **Service**: the service name of the stream. Blank is `web`.
    - **Stream**: shown, not editable.
    - **API document**: **None: follow links from the web address** for an ordinary web scan, or a source of an OpenAPI document to scan an API from; see [API scans](#dast-api). **Document address**, **Document path in the repository**, **Branch or tag** and **Send operations that change data** belong to it.
    - **Scan login** and **Check address**: optional, to scan as a signed-in user; see [Signing in](#dast-login).
5. Select **Save scan definition**.

A DAST scan definition cannot be a Product template: a web address belongs to one Environment of one project.

### Passive and active {#dast-modes}

**Passive** is the default. ZAP follows the links of the address and reads the responses; it does not attack the application.

**Active** also submits forms and sends attack requests to every parameter it finds, and it can create, change or delete data on the target. It needs both of these:

- the host's row on the **Hosts** tab has **Allow active scans (they change data on the target)** ticked, so its **Active scans** column says **Allowed**, and
- your confirmation on the form, the tick that says you are allowed to run an active scan against this address and that it can change or delete data there.

The confirmation is saved with your name, the date and the host. Changing the address to another host, or switching a passive definition to active, asks again; switching back to passive drops it. A run page, a schedule and the CI call show an active definition in red. A run's override cannot point an active definition at another host.

### Service and stream {#dast-stream}

The findings of a DAST scan definition arrive in one stream: its Environment, the scanner ZAP, the title and the service. The title is `DAST ` and the name of the definition, written when the definition is created. It never changes: renaming the definition keeps its stream. Treat the **Service** the same way: the stream includes it, so a service changed later makes the next scan open a new stream and leaves the old findings where they are.

A CI job that uploads a ZAP report of the same address has its own stream, by default with another title, so the two never close each other's findings.

### Signing in {#dast-login}

Without a login a DAST scan sees what a visitor who is not signed in sees. To scan as a signed-in user, choose a scan login. An owner of the Product, an `admin` or a `sec_admin` adds logins on the **Hosts** tab, see [Scan logins](../integrations/dast-routing.md#scan-logins).

- **Scan login**: the list shows the logins of the project's Product that are on, each as its name and host. The default is **No login: scan without signing in**. A login is for one host: one for another host than the web address is refused when you save.
- **Check address**: optional. An address of the target that answers with a success status (2xx) only when signed in, for example `https://app.example.com/api/me`. It must have the same scheme, host and port as the web address, and needs a login. Sabotix asks it once with the token before ZAP starts, and a refusal stops the scan. Blank means the login is not checked.

ZAP then sends the token with every request to the web address's own host and port, and renews it during the scan. It sends nothing to another host or port the spider follows a link to. A run's override can change the path but not the host: a run against another host cannot use the login. An active scan with a login changes data as that login's user, and the run page says so.

The scan page shows a **Scan login** line with the login's name and one of **Authenticated: yes**, **Authenticated: not checked (no check address)**, **Authenticated: not known yet** while it runs, or **Authenticated: no. The login was refused, so nothing was scanned.** Its steps are **Reachability**, **Login**, the spider and scan, and **Report**.

### A refused login {#dast-login-refused}

When the login fails, the scan stops at the **Login** step with exit code 78. Nothing is scanned or imported, and the scan page says which of four things happened:

- **The identity provider refused the login.** Check the client id, secret, user and scope on the Hosts tab, and the client in the identity provider. **Replace** the secret there if it changed.
- **The login got no token.** The identity provider did not answer from the scan runner, or its answer held no usable token. The runner trusts the certificate authorities of its own image, so a token endpoint with a private certificate authority fails this way.
- **The target did not accept the login** at the check address: it may not take a bearer token, or the login lacks a role.
- **The login did not reach the ZAP container.** Run the scan again; if it repeats, report it with the scan number.

A login that was turned off or removed after the scan was queued fails before the scan starts: the sentence names the login and asks you to check the Hosts tab.

A refused login, a target that did not accept it and a login that did not reach the scan are not retried, since the same login would fail again: correct it, then run the scan again. Only a login that got no token is tried once more.

### API scans from an OpenAPI document {#dast-api}

A definition can scan an API from its OpenAPI document instead of following links: choose an **API document** source and the document's address or repository path. By default such a scan sends only GET, HEAD and OPTIONS operations. See [Scanning an API from an OpenAPI document](dast-api-scans.md).

## Keep the settings of a run {#keep-settings}

When you run a scan without a definition, you can keep its settings.

1. On **Run scan**, choose the environment, the branch, the scanner and the scope as usual.
2. Open **Keep these settings** at the bottom of the form.
3. Tick **Save as a definition**. The name is suggested from the scanner, the scope and the branch, for example
   `semgrep-services-api-main`; change it if you like. It must be unique in the project.
4. To run it regularly, also tick **Run on a schedule** and choose the cadence, the day and the time. A schedule always
   runs a definition, so ticking it ticks **Save as a definition** too.
5. Select **Run now and save** to run the scan and save, or **Save only** to save without running.

The definition, the schedule and the scan are saved together. If the name is taken, or the scan cannot start, nothing
is saved and the form comes back as you filled it in.

A project has one schedule. If it already has one, saving a schedule here replaces it; the form says so.

## Keep the settings of a finished scan {#from-a-scan}

The page of a scan that ran without a definition shows **Keep these settings** with two buttons:

- **Save as definition** opens the definition form filled from the scan: its scanner, scope and Semgrep rulesets, and
  a suggested name. Check it and save it.
- **Schedule this** opens **Scan schedules** with the same settings ready to be saved as a new definition.

The buttons appear only for a scan that ran one scanner which a definition can hold (Semgrep, Trivy, Trivy Image or
Gitleaks).

## Schedules run definitions {#schedules}

Every schedule runs a scan definition. On **Scan schedules**, after choosing the project:

- choose **A saved scan definition** and pick it under **Use saved definition**, or
- choose **These settings, saved as a new scan definition**, then give a name (blank names it from the scanner and the
  scope), the scope and one scanner. The definition is saved with the schedule.

A schedule queues every active environment of the project that has a repository, each on the branch it was last
scanned on. A definition bound to one environment cannot be picked here, except a DAST scan definition, which runs in its own Environment.

When this release was installed, each schedule that had no definition and ran a single scanner (Gitleaks, Semgrep or
Trivy) was given one, named like `trivy-schedule-12`, with the schedule's scope. A schedule that ran several scanners
was left as it was: it keeps running them, and the list says it has no scan definition yet, until you edit and save
it.

## The edit page {#edit-page}

Selecting a definition's name, or **Edit**, opens its form. Below the form:

- **Runs** lists its latest scans, newest first, with their status, branch and the definition version they ran.
- **Schedules** lists the schedules that run it, with when they run next and an **Edit** link.

**History** lists every saved version of the definition and who saved it.

## See also

- [Manual scans](manual-scans.md)
- [Calling a saved DAST scan from CI](dast-from-ci.md)
- [Getting scans in](getting-scans-in.md)
