---
title: Troubleshooting and FAQ
type: how-to
audience:
  - everyone
verified: 0.9.19
updated: 2026-12-24
endpoints: []
settings:
  - APP_MODE
  - DEFAULT_LOCALE
  - MAIL_SERVER
  - MANUAL_SCAN_ENABLED
  - SCAN_REPORT_FILE_RETENTION_DAYS
  - SCAN_REPORT_KEEP_LATEST
enabled_by:
---

# Troubleshooting and FAQ

Common problems, what to check, and where the answer is in the dashboard.

## I cannot find my finding in the list {#cannot-find-finding}

If a finding you know about is not on the findings workbench or a project page, check the following:

- Open or closed: the workbench opens on your open findings. A finding that is fixed, a false positive or risk accepted is not in that list. Under **More filters**, **False positives** are excluded by default.
- Filters: active filters appear as chips below the filter bar. Select **Clear all** to remove them.
- Access: you see the findings of the Projects you have access to; without access to a Project its findings are not listed.
- Month: on the workbench, the triage and my-queue pages and a project page, the **Scope month selector** in the top bar limits the list to one month. Switch it to **All Time** or to the month you need.
- Search: free text matches finding titles, CVE or GHSA ids, components and file paths.

Learn more in [Findings workbench](../findings/workbench.md).

## My scan did not close the finding {#scan-did-not-close-finding}

A scan closes findings only when it was asked to and has the authority to:

- The import must ask for it. In API v3, `import-scan` closes when `close_old_findings` is true. A manual scan asks for it only when it scanned the whole repository and finished successfully.
- The report must be complete. A report that is not valid, or whose scanner does not say the run finished, closes nothing.
- It must be the newest run of its scan stream. If a newer run of the same stream has already completed, or the order of two runs on the same day cannot be told apart, the older one does not close. Send an increasing `build_id` so the order is known.
- The stream must be the same. A different Environment, scan tool, test title or service is a different stream, so the old findings stay open on the old one.
- The report must say what it scanned. A report that names no scan class, or a scan limited to some classes (vulnerabilities, secrets, licenses), closes only findings of those classes.

When nothing was closed, the import response says why: `close.skipped_reason` in API v3.

Review the rules in [Getting scans in](../scans/getting-scans-in.md).

## The finding was reopened {#finding-reopened}

If a finding you had closed is open again:

- The scanner reported it again in a later scan of the same stream, so the fix was not in what was scanned.
- A finding that is a false positive or risk accepted is not reopened by an import. An awaiting-fix acceptance is reopened when a fix the advisory names is published for the package; a newer release alone does not reopen it.

Learn more in [Changing status and bulk actions](../findings/changing-a-status.md).

## The CPE check sweep note says registry reads not ok: N HTTP 401 {#cpe-registry-reads-not-ok}

This note means that a private package registry profile rejected the credential used by the CPE check sweep. A registry that gives no usable answer is counted as a skipped read, not as a partial run. Only a failure while evaluating a finding makes the sweep count failed work.

The stored read error keeps the HTTP status for Maven, PyPI and npm, for example `release error: HTTP 401` or `jar error: HTTP 401`. A timestamped Maven snapshot such as `1.0.0-20261009.141244-222` is read from the `1.0.0-SNAPSHOT/` directory; do not create a separate registry path for the timestamped value.

1. Open **Integrations** › **Package registries** and edit the matching profile.
2. Replace the rejected credential with a read-only token. For GitLab, give it `read_package_registry`, a long expiry and a tracked owner; a group deploy token is a good fit.
3. Save the token on the profile.
4. Open **Test**, enter an example package and installed version, then select **Run Test**.

The failed rows become eligible to read again after the seven-day RETRY_AFTER interval. The note clears on the first CPE check sweep after that retry succeeds.

## I cannot approve my risk acceptance request {#cannot-approve-risk-acceptance}

If you opened a risk acceptance request and cannot approve it:

- Nobody can approve their own request, not even an `admin`. The dashboard says "You cannot approve your own risk acceptance request." A second person must decide.
- Anyone else with the `admin` or `sec_admin` role can approve. Other people need at least the approval level the Project sets: "You do not have sufficient access to approve this request." means your access to the Project is below it, and "This product requires Security Admin approval." means only `sec_admin` and `admin` may.

Read the workflow in [Risk acceptance](../governance/risk-acceptance.md).

## Issue could not be created or target was refused {#issue-creation-failed}

When creating an issue in an external tracker fails:

- Binding: a Project's issues go to its issue tracker target (a saved connection plus one target). A creation is refused when the binding is disabled, when its connection is disabled or does not handle issues, or when the target is not the one bound to the finding's Project.
- Credential: the connection's token must still be valid and be allowed to create issues in that target. Test the connection under **Integrations** › **Connections**.
- Target: the remote project may have been moved or archived, or have issues turned off.

See [Issues and tracker sync](../integrations/issues-and-tracker-sync.md).

## Integration connection test failed {#connection-test-failed}

When the test of a saved connection fails:

- Address: it must start with https://. The page says so, and refuses loopback, link-local, cloud metadata and reserved addresses, including a host name that resolves to one. Private addresses such as 10.x or 192.168.x are allowed.
- The failure text names the kind of problem and a reference: a timeout, a TLS failure (certificate or protocol), a host name that cannot be resolved (DNS), a refused connection or an unreachable host. The details are in the application log under that reference; give it to your administrator.

Read more in [Integrations overview](../integrations/overview.md).

## Email notification was not received {#email-not-received}

If an expected e-mail does not arrive:

- Application mode: in `development` mode (`APP_MODE`) the dashboard sends no e-mail and writes a log line instead. An `admin` sets the mode under **Settings** › **Application**; see [Mail server, SIEM forwarding, and application mode](../administration/mail-siem-and-mode.md).
- Mail server: with no SMTP server set (`MAIL_SERVER` empty), nothing is sent, and the log says so. An `admin` can check it under **Integrations** › **Mail** with **Test Connection**, which sends a test message to the e-mail address of their own account.
- Your own setting: under **Profile** › **E-mail notifications**, check that the general setting is not **Off** and that **Custom** has the kind ticked. A Project listed under **Projects with their own setting** follows its own setting. See [E-mail notifications](../you/my-preferences.md#email-notifications).
- The Project's setting: a maintainer can turn scan e-mails and stale warnings off for everybody in the Project's notification settings.
- Your access: scan e-mails go to everyone with access on the Project; late scan, SLA and awaiting-fix e-mails need developer access or higher, and scheduled scan reports owner access.

Review notification settings in [Notifications](../notifications/notifications.md) and [Scan reports](../notifications/scan-reports.md).

## I get too many e-mails {#too-many-emails}

- Choose what you get: open the link **Manage your e-mail notifications** at the end of a project e-mail, or **Profile** › **E-mail notifications**. Choose **Custom** and untick the kinds you do not need, or **Off**.
- One noisy Project: select the bell button on the Project page and give the Project its own setting. The other Projects keep your general setting.
- Scan e-mails still arrive with **Off**: your address is probably under **Extra Email Recipients (Optional)** in the Project's notification settings. Ask a maintainer of the Project to remove it.
- Some e-mails are always sent, approval requests for example. See [What is always sent](../you/my-preferences.md#always-sent).

## I cannot download the report file {#cannot-download-report}

If downloading a scan report fails:

- Access: you need owner access on the report's Project, or the `admin` or `sec_admin` role.
- Not ready: a report that is still being made answers that it is not ready yet.
- Removed file: a file older than **Keep report files for (days)** (`SCAN_REPORT_FILE_RETENTION_DAYS`, 90 days by default) is removed, unless it is one of the latest 3 files of its report (`SCAN_REPORT_KEEP_LATEST`). The report page says "The file was removed on" a date, and keeps its number and SHA-256 so a copy you hold can still be verified.

Learn more in [Scan reports](../notifications/scan-reports.md).

## Manual scan does not start {#manual-scan-does-not-start}

If an on-demand scan does not start:

- Switch: the dashboard answers "Manual scanning is disabled for this instance (MANUAL_SCAN_ENABLED)." while an `admin` has not turned on **Enable Scans** (`MANUAL_SCAN_ENABLED`, off by default) under **Settings** › **Scans**.
- One scan at a time: an Environment runs one scan at a time. Wait for the active one to finish or cancel it.
- Role: starting a repository scan needs developer, maintainer or owner access on the Project, or the `admin` or `sec_admin` role; a DAST scan needs maintainer or owner, or `admin` or `sec_admin`.
- Policy: a Project excluded by policy cannot be scanned.

See [Manual scans](../scans/manual-scans.md).

## Interface shows mixed English and Turkish text {#mixed-language-display}

If parts of the interface are in English while you use Turkish:

- Your language: choose it with the **Language** button at the bottom of the sidebar. **Default** follows the language the administrator set (`DEFAULT_LOCALE`). The browser's language is used only to preselect the first-sign-in dialog; pages follow your choice or the default.
- Text that stays as it is: scanner output, finding titles and descriptions, CVE data, stored values, audit log action names and detail, and API responses are not translated.

See [Profile](../you/my-preferences.md).

## Redirected back to the sign-in page {#redirected-to-login}

If you are returned to the sign-in page:

- Inactivity: a session ends after 30 minutes without activity.
- **Your sign-in attempt expired**: the sign-in took too long or its link was already used, for example from a second tab or the back button. Select **Continue** to start again.
- **Sign-in was not completed**: the sign-in was cancelled or the sign-in service did not permit it. You can try again.
- **Signed in, but not allowed in**: your account is deactivated in the dashboard; only an administrator can switch it back on.
- **No e-mail address on your account**: the sign-in service gave the dashboard no e-mail address, and the dashboard needs one. Ask your administrator to add one.
- **E-mail address not verified**: the sign-in service has not verified your e-mail address, and the dashboard account with that address belongs to a different sign-in. Ask your administrator.
- **Sign-in is unavailable right now**: the sign-in service could not be reached. The page shows a reference to quote.

Read more in [Sign in and first look](../start/sign-in-and-first-look.md).

## What to do with an error reference or correlation ID {#error-correlation-id}

When something unexpected fails, the dashboard shows a short reference instead of the error text: the **Reference** on the **An unexpected error** page, or "reference" or "correlation ID" in a message. It is 12 characters, for example `a1b2c3d4e5f6`.

- Give the reference to your administrator.
- An administrator searches the application log for it and finds the full error there.

Administrators can also check scheduled jobs under **Operations** › **Job health**; see [Job health, audit log, and retroactive actions](../administration/job-health-and-audit.md).

## See also {#see-also}

- [Sign in and first look](../start/sign-in-and-first-look.md)
- [Findings workbench](../findings/workbench.md)
- [Getting scans in](../scans/getting-scans-in.md)
- [Settings reference](../administration/settings.md)
