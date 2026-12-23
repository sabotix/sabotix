---
title: Manual scans
type: how-to
audience: [developer, maintainer, owner, sec_admin, admin]
verified: 0.9.13
updated: 2026-12-21
endpoints:
  - manual_scans.run_scan_form
  - manual_scans.list_jobs
  - manual_scans.job_detail
  - manual_scans.schedules
  - manual_scans.api_guide
settings:
  - MANUAL_SCAN_ENABLED
  - MANUAL_SCAN_SCANNERS
  - MANUAL_SCAN_IMAGE_SCAN_ENABLED
  - MANUAL_SCAN_BUILD_SCA_ENABLED
  - MANUAL_SCAN_PUBLIC_CLONE_ENABLED
  - MANUAL_SCAN_DEFAULT_BRANCH
  - MANUAL_SCAN_SCANNER_DB_VOLUME
  - MANUAL_SCAN_SEMGREP_EXCLUDE
  - MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED
  - MANUAL_SCAN_SEMGREP_RULESET
  - MANUAL_SCAN_SEMGREP_RULES_VOLUME
enabled_by: MANUAL_SCAN_ENABLED
---

# Manual scans

Start a scan of an Environment's repository from the dashboard, pick its scanner and rules, scan a container image on a private registry, schedule recurring scans or start one over the API. To watch a scan, read its logs, retry it or check how findings close, see [Following a scan](following-scans.md).

## Before you start {#before-you-start}

- Starting a scan needs the developer, maintainer or owner level on the project, or the `admin` or `sec_admin` role. **Scans › Scan history** lists the scans of the projects you can see; cancelling and retrying a scan, creating or deleting a schedule, saving a definition from the form and reading runner logs need maintainer or higher.
- The Environment needs the address of a repository on a host with a connection, or of a public repository on github.com or gitlab.com ([Scanning a public repository without a token](#public-repository)), and the project must not be excluded by policy. A [DAST scan](dast-scans.md#dast-run) of a saved web address needs no repository.
- Exactly one scan may run per Environment at a time. While one is active, a second cannot start until it finishes or is cancelled.
- An administrator controls what is offered with these settings:
    - **Settings › Scans › General › Enable Scans** (`MANUAL_SCAN_ENABLED`, default off).
    - **Settings › Scans › Scanner selection › Enabled scanners** (`MANUAL_SCAN_SCANNERS`, default Trivy).
    - **Settings › Scans › Scanner selection › Enable container image scans** (`MANUAL_SCAN_IMAGE_SCAN_ENABLED`, default off).
    - **Settings › Scans › Scanner selection › Enable build SCA** (`MANUAL_SCAN_BUILD_SCA_ENABLED`, default off).
    - **Settings › Scans › Runner › Default branch** (`MANUAL_SCAN_DEFAULT_BRANCH`, default `main`).
    - **Settings › Scans › Runner › Offline scanner databases** (`MANUAL_SCAN_SCANNER_DB_VOLUME`, default empty). Set it to a claim such as `pvc/scanner-db`; a scan then mounts four of its directories read-only and downloads no databases, in feed mode too.
    - **Settings › Scans › Scanner selection › Semgrep path exclusions** (`MANUAL_SCAN_SEMGREP_EXCLUDE`, default empty). Comma-separated patterns for files Semgrep skips.
    - **Settings › Scans › Runner › Semgrep Registry rules** (`MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED`, default off, changed by an `admin`). Until it is on, Semgrep runs only the bundled open rules; see [Which Semgrep rules run](#semgrep-rules).
    - **Settings › Scans › Runner › Scan public repositories without a token** (`MANUAL_SCAN_PUBLIC_CLONE_ENABLED`, default off, changed by an `admin`, applies from the next scan). See [Scanning a public repository without a token](#public-repository).

## Launching a manual scan {#run}

1. Open **Scans › Run scan**. **Run scan** in the Project page's **Scan** menu (developer or higher) and an Environment's **Run scan** button on **Environment Management** open the same form with the Environment chosen.

    ![The Run scan form after Check: Scan readiness, the fields, Queue the scan and the Scope check below it](../img/scans/run-form.png#only-light)
    ![The Run scan form after Check: Scan readiness, the fields, Queue the scan and the Scope check below it](../img/scans/run-form-dark.png#only-dark)
2. Choose **Product**, **Project** and **Environment**.
3. Enter the **Branch / tag / commit ref**. It starts empty.
4. Optionally enter a **Scope**: comma-separated subdirectories. Blank means the whole repository.
5. Select **Check**. It resolves the ref to a commit and lists the scope's manifests (**Scope check**) below **Queue the scan**; a summary above **Run now** links to it. An invalid ref is refused with "Could not resolve".
6. Choose the **Scanner**. Trivy checks dependencies and skips test directories (`**/tests`, `**/test`, `**/*.Tests`) by default ([override in a scan definition](scan-definitions.md#trivy-skip-dirs)); Semgrep runs static analysis with its **Semgrep rulesets** (bundled open rules, plus Registry packs when enabled). Disabled scanners are greyed with the reason.
7. Select **Run now**, under **Queue the scan**, once a ref is chosen. It queues the scan and opens its page, which [Following a scan](following-scans.md#job-detail) describes.

If the Environment was last scanned on another branch, the form warns that this scan mixes both branches' findings. A successful scan of the whole repository closes the findings of its stream that it does not report, so findings only the other branch reported are closed. The **Scan readiness** panel shows whether the installation can run a scan and what is missing.

If the chosen project has no notification recipients, the form warns that new findings from the scan are not emailed; maintainers and higher get a link to the project's **Notification Settings**.

When scans read the scanner database volume and the dispatcher can read the `scanner-data-updater` CronJob, a **Scanner data updater** row joins the list: ready when the CronJob succeeded within 36 hours, a warning otherwise. The row never blocks a scan. The [Job health](../administration/job-health-and-audit.md#system-health-indicators) page has a card for the same CronJob.

## Scanning a public repository without a token {#public-repository}

A public repository on **github.com** or **gitlab.com** can be scanned without a connection and without a token of your own. It is off until an `admin` turns on **Scan public repositories without a token** (`MANUAL_SCAN_PUBLIC_CLONE_ENABLED`, **Settings › Scans › Runner**).

- **When it applies.** The switch is on, the Environment's repository address is on `github.com`, `www.github.com` or `gitlab.com`, and that host has no connection under **Integrations › Connections**. A host with a saved connection, turned on or off, keeps the rules of a connection: there is no "try without a token" choice for it. Any other host, including Bitbucket, Azure DevOps and a GitLab of your own, needs a connection.
- **What happens.** **Check** and **Run now** ask the host's public API, without a credential, for the branch or tag and the list of files. The scan runner then clones the repository without a credential. No token is stored for such a scan or sent with it, even when the Project has a token of its own. **Scan readiness** says "Public repository on github.com: it is scanned without a token." and, for the clone credential, "Not needed: the repository is cloned without a credential." The scan's page shows **Cloned without a token** under **Repository**.
- **Who can use it.** The same people who can start any scan ([Before you start](#before-you-start)). Only an `admin` turns the switch on or off.
- **Limits.**
    - Only the two hosts above.
    - No scanner that builds the repository: Dependency-Check, and the .NET package restore of build SCA, are refused with "A scan without a token does not build the repository: choose a scanner that reads files, or add a connection for github.com." Scanners that read files run as usual.
    - Submodules and Git LFS files are not fetched: a submodule's folder stays empty and an LFS file stays a pointer text.
    - github.com applies an hourly limit to requests without a token, and gitlab.com may limit them too, so many scans in a short time can be refused until the limit passes.
    - A configuration file the repository carries for Trivy, Grype or Syft (`trivy.yaml`, `.grype.yaml`, `.syft.yaml`) is not read: a repository that anyone can write does not choose where the scanner connects. A `.trivyignore` file is still read.
    - The scan runner must be the one of this release or newer. An older image refuses the scan, which ends like a failed clone (the last item below), so an administrator turns the switch on only after this release's runner image is in use.
- **If the repository is private or missing.** The scan is not queued, and the page says: "github.com did not show this repository, branch or tag to a reader without a token. Check the address and the branch or tag; if the repository is private, add a connection for github.com in Integrations › Connections." When the host is limiting requests it says "github.com is limiting requests without a token right now. Try again later, or add a connection for github.com." When the host does not answer it says "github.com did not answer a request without a token. Try again later, or add a connection for github.com." (the host's name is `gitlab.com` for that host.)
- **If it changes after the scan is queued.** A repository made private after the queue ends the scan with "The repository could not be cloned without a token: it is private, was removed or renamed, or the host did not answer. The scan was not retried."; **Retry scan** on the scan page tries again. A scan queued before an `admin` turned the switch off ends with "Scanning public repositories without a token was turned off before this scan started." A scan queued before a connection was saved for its host ends too and says so: run it again and it follows that connection's rules.

## Scanning a web address with DAST {#dast}

A saved web address is scanned with ZAP, without a repository. Running one, scanning another address once and scheduling a scan are on the page [DAST scans](dast-scans.md).

## Scanning an image on a private registry {#private-registry}

**Trivy Image** scans a container image by its digest (`<image>@sha256:...`). A registry that allows anonymous access needs nothing more. For a private registry, an administrator adds a profile under **Integrations › Package registries**: ecosystem **Container image registry (OCI)**, the address as `https://<host>`, basic or bearer authentication with a read-only account, and **Which Projects may use this login**: every Project, or only the Products and Projects ticked. A host may have several; a saved credential cannot be read back.

Under the image, **Registry login** lists this Project's logins for the image's registry, and **No login**; the only one is preselected, with several pick one. "This registry has a login, but not for this Project" means its logins belong to other Projects. A saved scan definition keeps its login; a scan whose login was deleted, turned off, moved or closed to the Project fails with a sentence. The credential reaches only that scan, as a file deleted when it ends. A pull the registry refuses names its host. A registry on a private network address also needs a network rule from the installation.

![The Run scan form with a Trivy Image digest entered; under it, the Registry login list with one login](../img/scans/run-form-registry-login.png#only-light)
![The Run scan form with a Trivy Image digest entered; under it, the Registry login list with one login](../img/scans/run-form-registry-login-dark.png#only-dark)


## Which Semgrep rules run {#semgrep-rules}

A Semgrep scan runs the open rules that come with the scan runner image. The run form shows how many they are and for which languages. They are far fewer than the Registry's `p/default`, so a scan without findings is not a clean bill. The scan page marks such a task **Bundled open rules only: narrow coverage**, and a "Rule source" line under it names the rules used (a login or token in a rules address is masked).

The Registry's packs (`p/default`, `p/security-audit` and the other `p/`, `r/`, `s/` packs) run only after an `admin` turns on **Semgrep Registry rules** (`MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED`, default off, applies from the next scan job). The setting shows the Registry rules' licence notice and asks you to confirm: turning it on accepts that licence for your organization.

- **Switch on:** with the intel feed off and **Semgrep security rulesets** (`MANUAL_SCAN_SEMGREP_RULESET`) empty, Semgrep runs `p/default`. Packs written in that setting are offered on the run form and used.
- **Switch off:** packs written in `MANUAL_SCAN_SEMGREP_RULESET` stay in the setting unused. The run form offers no Registry pack and says why, an API request with one is refused with HTTP 409, and **Scan readiness** lists the unused packs.
- **Queued before the change:** a scan queued with a Registry pack is refused when its job is built, with a sentence that says so; run it again.
- **Your own rules host:** a URL to it works with the switch off; only rules hosted by Semgrep (the packs, `auto`, semgrep.dev addresses) need the switch.
- **Intel feed on:** the feed cannot carry the Registry rules; they run only if an administrator also writes a pack in **Semgrep security rulesets**.
- **Local rules:** an `admin` can mount your own rules as **Local Semgrep rules** (`MANUAL_SCAN_SEMGREP_RULES_VOLUME`); Semgrep reads them with the bundled rules and never contacts the Registry.

A Semgrep scan closes only findings of rules it had. After you change the rule set, findings of rules the new one lacks stay open, and **Finding summary** says how many ([details](following-scans.md#closing-findings)). A CI upload closes whatever its report does not contain.

## Understanding scan behavior and streams {#scan-behavior}

- **A manual scan of a repository closes what it no longer finds, like a CI upload.** Every run re-imports into its stream. When it scanned the whole repository and finished successfully, a finding of that stream it does not report is closed, and a closed finding it reports again is reopened. A scan of some subdirectories, a scan that failed, was cancelled or timed out, and a scan that left dependencies unchecked close nothing. The report of an older job that arrives after a newer one closes nothing either. A Trivy scan looks for vulnerabilities only, so it never closes a licence, secret or misconfiguration finding. A Gitleaks scan that finishes and finds no secret closes the earlier secrets too. Whether the scan was started on this page, through the API, by a schedule or from a scan definition makes no difference. Platform DAST runs of a saved target close what they no longer see too ([details](following-scans.md#dast-scan)).
- **Findings arrive in their own stream**, named `Manual Scan (scanner)`. Running the same scan again updates that stream and leaves the imports from your CI pipelines alone.

## Scheduling recurring scans {#schedules}

A schedule belongs to a Project. Choose **Product → Project**, **Cadence** (Daily or Weekly), **Weekday**, **Time** (Turkey time), **Scope** and **Scanners**, then **Save schedule**. Each run queues every active Environment of the Project that has a repository address, on the branch of its latest imported scan; an Environment with no earlier scan is skipped and the schedule shows it.

![The scan schedules page](../img/scans/schedules.png#only-light)
![The scan schedules page](../img/scans/schedules-dark.png#only-dark)

1. Open **Scans › Schedules**, or use the schedule button on a Project page.
2. The table lists the configured schedules with their next run. Use **Edit** or **Delete** on a row.

A saved DAST scan definition can be scheduled too; see [Scheduling a DAST scan](dast-scans.md#dast-schedule).

## Triggering scans via API {#api-trigger}

**Scans › API integration** shows the calls: a token an administrator issued with the `scan` and `read` scopes starts a scan on an Environment and reads its status; runner output needs the separate `scan_logs` scope. The same scanner, configuration and one-scan-per-Environment rules apply.

A saved DAST scan definition is started the same way, by its name and without a `ref`; see [Calling a saved DAST scan from CI](dast-from-ci.md).

In the status response, `error` on a task whose `status` is `succeeded` is a note about an incomplete result (today: Trivy could not determine some Maven versions, see [A scan marked incomplete](following-scans.md#maven-incomplete)), not a failure. Clients decide success from `status`.

## See also {#see-also}

- [DAST scans](dast-scans.md)
- [Following a scan](following-scans.md)
- [Getting scans in](getting-scans-in.md)
- [Findings workbench](../findings/workbench.md)
