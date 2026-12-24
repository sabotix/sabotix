# Changelog

## [Unreleased]

## [0.9.20] - 2026-12-24

### Added
- Profile has an "E-mail notifications" section in place of "Report e-mails". Everyone chooses which e-mails about their
  projects they get: all, only the kinds they tick (scan results, late scans, SLA breaches, reports), or none. Any project
  can have its own setting, which wins over the general one. Everything stays on until somebody changes it.
  None also stops AI review results (except of the person's own decision) and the upload problem e-mail to owners.
- The project page has a bell button that opens this setting with the project filled in, and every project e-mail ends
  with a link to it.

### Changed
- Turning report e-mails off now also stops the weekly developer report. This includes people who had turned off the
  scheduled scan report e-mails before; ticking "Reports" on the Profile page brings both back.
- A person's setting also counts when they are the project's product manager or technical contact, matched by e-mail
  address. Before, those two got the e-mails whatever they had chosen. Extra e-mail recipients of a project are not
  affected.

### Fixed
- The logo header of an e-mail is as wide as the card below it.

## [0.9.19] - 2026-12-23

### Added
- The findings lists show what the newest AI review of a finding said, with the same label as the finding's page.
- Every e-mail starts with the installation's logo and name (the uploaded ones, else the product's), linked to the dashboard. The picture is inside the message, so nothing is fetched to show it.
- The weekly report e-mails have a button that opens the dashboard.
- Slack and Teams messages have a link: to the project for a new scan, a late scan, an SLA breach and a malicious package, to the finding for a fix that appeared or an acceptance that ended.
- In the scan notification e-mail the project and every listed finding link to their pages.

## [0.9.18] - 2026-12-23

### Added
- The page header, page footer and sign-in page link to the product's website by default. Administrators can change the
  address with `WEBSITE_URL` (Instance branding > Links); the page itself sends no request there.

### Changed
- The "Source code link" section of Instance branding is now called "Links".

### Fixed
- Pressing Enter in a settings field saves the section. It used to delete a saved value.
- Saving one settings section no longer drops unsaved changes of another: the page asks whether to save them, continue
  without them or cancel.

## [0.9.17] - 2026-12-23

### Added
- A new installation asks an administrator whether to turn on the EPSS, CISA KEV and security advisory downloads,
  showing what is fetched and sent, and can download at once; nothing is requested before the answer. An upgraded
  installation with one of the two switches off is asked once; no setting changes by itself.

### Fixed
- The EPSS and CISA KEV downloads use far less memory (the first one took about 1.4 GiB), including the nightly run,
  Fetch now and uploads.

### Security
- Updated dependencies with known vulnerabilities: flask 3.1.3, pypdf 7.4.2 and svglib 2.6.0 in the application, certifi
  2026.11.20 in the scan runner.

## [0.9.16] - 2026-12-23

### Added
- Helm charts for the dashboard and for the PostgreSQL, Keycloak, Valkey and optional Cloudflare tunnel it needs.

### Changed
- Docker Compose and the Helm charts run Keycloak 26.8.4 from the product's own image, with the sign-in theme inside. An
  existing Compose installation is upgraded at its next start.
- New look for the Keycloak sign-in pages, light and dark. The realm's display name is shown only when it is one of your
  own.
- New default logo and favicon; a logo you uploaded stays.

### Fixed
- The upgrade plan marks and ranks packages with known exploited vulnerabilities from the live KEV list.

## [0.9.15] - 2026-12-22

### Added
- "Add a Project step by step" works without a source code connection for a public repository on github.com or
  gitlab.com, while "Scan public repositories without a token" is on. The CI step says when the host runs no GitLab CI
  jobs, and the result page has a "Run a scan now" button.

### Changed
- The Environment form says "Repository address". Texts about the bundled Semgrep rules are shorter, and the old-image
  note is gone where a scan runner is used.

### Fixed
- A new installation no longer shows jobs as Overdue for a time before it existed.
- A finding says that threat intelligence is not loaded when the installation holds no EPSS or KEV data.
- The weekly brief no longer says the backlog is growing when discovery did not change.
- The Run scan form names Settings › Scans for a scanner that is off.

## [0.9.14] - 2026-12-22

### Added
- User guide: a new page, Install a scan runner; the Job health page describes the settings encryption key card and
  `flask settings-secrets`.

### Changed
- A new account no longer sees What's new entries of older releases.
- The "Onboard a customer" wizard is now "Add a Project step by step", at the same addresses.
- Vuln intelligence shows no Intel feed card while the feed address and licence key are not both set, unless a licence
  is in force or the build trusts a feed or licence key. Set the feed up with `INTEL_FEED_URL` and
  `INTEL_FEED_LICENCE_KEY`.
- OWASP category descriptions are now in our own words; only the category names and identifiers are credited to OWASP
  (CC BY-SA 4.0).
- User guide: many pages were corrected to match the product.

### Fixed
- A Run scan with Semgrep closes a finding only when the run had that finding's rule; a report that lists no rules
  closes nothing, and the scan page says how many findings stayed open. Findings closed by earlier scans are not
  reopened, CI uploads are unchanged, and rules in `MANUAL_SCAN_SEMGREP_EXCLUDE_RULES` may still close.
- Connected features lists the Intel feed only where Vuln intelligence shows its card.
- The breadcrumb of the parser pages says Parsers, and the delete button of a risk acceptance has a name for screen
  readers.

## [0.9.13] - 2026-12-22

### Added
- A Setup checklist page (Administration, `/config/setup`, administrators and security administrators), a matching card
  on the Projects page, and clear empty states for an installation without Projects.
- AI review says when it is off or has no provider, and Settings > AI review shows which finding fields are sent and
  which are masked. Related pages note that the AI scope has no effect while AI review is off.
- Run Scan can scan a public repository on github.com or gitlab.com without a token when no connection exists for the
  host (`MANUAL_SCAN_PUBLIC_CLONE_ENABLED` under Settings > Scans > Runner; off by default, on in Docker Compose). It
  needs a runner image built from this version, and Trivy, Grype and Syft ignore configuration files in such a
  repository.
- The dashboard can read settings stored encrypted with `SETTINGS_ENCRYPTION_KEY` (64 hexadecimal characters, optional);
  nothing is encrypted by itself yet. It comes with the command `flask settings-secrets status|seal|unseal|forget` and a
  card on Administration > Job health; Docker Compose generates the key at its first start.
- New setting `SOURCE_CODE_URL` (Administration > Instance branding, "Source code address"): when set, the page footer
  shows the licence and a "Source code" link.
- User guide: a new page, First setup.

### Changed
- The application image can also be built from the official Python image; the images carry the product LICENSE and
  NOTICE and a licence label.
- The product is declared under AGPL-3.0-only, and the third-party notices of the images refer to it and to the NOTICE
  file.
- The default image tags of the Docker Compose files follow the product version.
- Scan readiness tells you to fill the scanner database volume with the runner image's `scanner-data-update` command or
  its export tool.

### Fixed
- A Run Scan with Gitleaks on a repository without secrets succeeds and closes earlier secrets. An empty report from a
  CI upload or a failed run still closes nothing.
- The first start on an empty database no longer fills the logs with errors.
- The Environment form refuses a type or status it does not offer; an existing row with another value can still be saved
  unchanged.
- Run scan readiness no longer offers Semgrep or scan pod options that the installation's scan runner cannot use (Docker
  Compose).
- Connected features shows an OpenRouter key that cannot be decrypted as not usable instead of "on".

### Security
- A setting that cannot be decrypted is treated as not set and is never replaced by another credential. Features that
  need such a secret stop with a message naming the setting, and a typed value that starts with `sealed:` is refused.

### Upgrade notes
- A later version will encrypt settings on save and require `SETTINGS_ENCRYPTION_KEY` in production mode.

## [0.9.12] - 2026-12-22

### Added
- Scan runners: Run Scan can be executed by a pull runner. Administrators manage runners under Settings > Runners (the
  token is shown once, changes are audited) and choose Direct (default) or Scan runners in Settings > Scans > Runner >
  Scan dispatch (`MANUAL_SCAN_DISPATCH_MODE`); scans keep starting as Kubernetes Jobs until the mode is changed.
- The runner image has `register`, `run` and `reset-token` commands and two executors, `in-process` (Docker Compose) and
  `kubernetes`. The runner API is under `/api/runner/v1`, described in the runner protocol document.
- `flask scan-runner create` creates a runner from the command line (`--tag`, `--token-file`, `--enable-scans`,
  `--add-scans`, `--no-run-untagged`).
- A runner can keep its own scanner data (`cache` mode, the downloads are listed under Outbound connections);
  `SCAN_RUNNER_DATA_SCANNERS` limits which data it keeps, and the Compose runner keeps only Trivy's databases. With the
  intel feed on, the Compose profile `feed` fills the data instead.
- The in-process runner does not run Dependency-Check, and the Compose runner does not run Grype.
- A Kubernetes runner is configured with `SCAN_RUNNER_NAMESPACE`, `SCAN_RUNNER_IMAGE` and related variables;
  `SCAN_RUNNER_SYSTEM_ID_FILE` keeps a runner's id across restarts.
- With scan runners, the scan page, Run scan readiness and Job Health show which runner has a scan, why one waits and
  how old the scanner data is. A DAST scan needs a runner with the `dast` tag and ZAP.
- Docker Compose installation: the dashboard, scheduler, PostgreSQL, Valkey, Keycloak and a scan runner on one machine,
  on `127.0.0.1:8080` (sign-in on `keycloak.localhost:8081`), with generated passwords
  (`docker compose run --rm init show` prints the first administrator's) and Run scan on for Trivy, Semgrep and
  Gitleaks. `--profile dast` adds a ZAP runner; targets on private addresses need `SCAN_RUNNER_ALLOWED_TARGET_CIDRS` or
  `SCAN_RUNNER_ALLOW_PRIVATE_TARGETS`.
- The guide page "Try with Docker Compose" covers first sign-in, upgrade, backup and restore (`init import-secrets`). A
  database backup holds connection tokens in clear text. Supported versions: PostgreSQL 18.7, Valkey 8.1.13, Docker
  29.1.3 with Compose 2.40.3.
- Anchore Grype 0.122.1 as a Run scan scanner, off until `Grype` is added to `MANUAL_SCAN_SCANNERS`; its database takes
  about 3.5 GiB. It is refused while the intel feed is on or a scanner database volume is set, and otherwise needs
  access to `grype.anchore.io:443`.
- The scan runner image also builds for linux/arm64 (no scan has been run on arm64 yet).
- Draft RBAC and admission policy files for the Kubernetes runner (admission policy needs Kubernetes 1.30 or later).
  They are drafts, tried only on a test cluster.

### Changed
- The scan page shows an earlier attempt's error as "Attempt 1 ended: ..." instead of a red failure.
- Settings > Scans has a `ZAP (DAST)` box.
- Without a licence or intel feed, the Licence page says no licence is required, and the Licence menu entry, the
  included AI service card and the licence notices are shown only when they apply.
- The optional draft build sandbox admission policy accepts DAST jobs and Trivy Image jobs with a registry certificate;
  the image policy has a new `zapImage` key.

### Fixed
- A signed-in browser no longer gets a 500 error when the session store (Valkey) is down, does not answer or holds an
  unreadable record; the request is treated as signed out.
- A scan whose pod can never start no longer holds its slot until the time limit runs out; the attempt ends early and
  the normal retry rule applies.
- A Trivy Image scan of an image that is not in the registry says so and ends at once.
- Trivy Image scans no longer fail when a scanner database volume is set.
- A report upload that meets a database deadlock is retried, or answered 503 so the uploader can try again, instead of
  being refused for five minutes.
- Saving Settings > Scans no longer drops a scanner such as ZAP that the page had no box for.
- Five scan readiness texts are now translated into Turkish.

### Security
- A fresh installation takes its first administrator only from the Keycloak `admin` group, no longer from a fixed user
  name or e-mail address. Existing installations are not affected.

### Upgrade notes
- `MANUAL_SCAN_NAMESPACE` has no default any more. If you run scans in Kubernetes, confirm that the setting is saved
  before upgrading, or scans report not ready.
- Migration `274` is additive. Creating a runner and switching Scan dispatch is optional.
- Before enabling Grype, rebuild and pin the runner image (`MANUAL_SCAN_AGENT_IMAGE` and its digest). A Kubernetes
  runner also needs a rebuilt image to report `Unschedulable`.
- The application image now builds the Keycloak login theme, so that build stage needs bash and python3 in the base
  image.

## [0.9.11] - 2026-12-11

### Added
- The scan page and the Run scan forms warn when a Project has no e-mail recipients for new findings.
- User guide: DAST scans have their own page.

### Changed
- A repository Run scan now updates the scanner's existing stream and reopens findings it reports again. It closes those
  it no longer reports only after a complete, successful run of the whole repository.
- A vulnerability run never closes a licence, secret or misconfiguration finding.
- Run scan streams show the scanner's name with a "Run scan" badge; exports and the API keep the stored title.
- Trivy repository scans skip test directories by default; a scan definition's own `--skip-dirs` replaces that list.
  Container image scans are unchanged.
- The scan runner image uses Trivy 0.77.0 (CI examples still name `aquasec/trivy:0.74.0`), and a scan definition can no
  longer pass `--trace-http` or `--cacert`.
- Trivy no longer checks for new versions or sends telemetry, and Syft no longer checks for updates.
- Tracker issues are assigned to the Project's Developer from Access (the old technical contact only when Access has
  none), and a GitLab issue gets a comment that mentions the Owner and other developers and maintainers. The person
  shown and assigned is the earliest one granted.

### Fixed
- Scan jobs and tasks show their real start time, also for very short scans.
- The closed count on a scan page counts real closes.

### Removed
- The "Findings this scan did not report" list and its `close-candidates` endpoints
  (`POST /scans/<id>/close-candidates`, `POST /manual-scans/<id>/close-candidates`).

### Upgrade notes
- After upgrading, not before, set `MANUAL_SCAN_AGENT_IMAGE` to the `scan-runner:2026.12.11` image and
  `MANUAL_SCAN_AGENT_IMAGE_DIGEST` to its registry digest.

## [0.9.10] - 2026-12-07

### Added
- AI review and Test Connection work with Gemini 4 models (`gemini-4-*`). Gemini 2.5 and 3 requests are unchanged.

### Upgrade notes
- Apply the scan runner RBAC manifest: the scheduler service account is now in the scan dispatch RoleBinding.

## [0.9.9] - 2026-11-21

### Changed
- Finding search (Findings page, Project page and `/api/v2/findings/`) also matches the file path.
- The Project list, Risk Acceptances and False Positives keep your page, search and Product filter after an action.
- User guide: CI upload health has its own page.

### Fixed
- An Inventory Watch finding stays open when the package moves to another version that is still affected.
- The Run scan form's branch warning no longer says that a new scan closes the other branch's findings.
- The manager role no longer sees an "Open Triage Queue" button on the Weekly brief.

### Removed
- Old query parameter names: use `product_type_id` instead of `type=` on the metrics pages, and `product_id` instead of
  `project=` or `project_id=` on CI upload health and Relocated risk. Saved links with the old names show the unfiltered
  page.

### Security
- AI review no longer runs on secret scanner findings; they show "Not applicable".
- Credentials are masked better in the text sent to AI models.
- New imports store a finding's description, mitigation and steps to reproduce with credentials masked; finding identity
  does not change. Gitleaks, Trufflehog and GitLab Secret Detection keep their own masked text.

### Upgrade notes
- Findings stored before 0.9.9 are not rewritten by the upgrade. On their next reimport they show `seen_updated` once
  and run the No-Fix revalidation once.

## [0.9.8] - 2026-11-19

### Added
- Issue rules open issues for Inventory Watch findings. While such an issue is open, no second one is opened for the
  scanner finding of the same risk. Relocated-risk findings still go to their scanner finding.
- Internal advisory pages show how many findings were opened, are open and are closed, and why they closed. Staff also
  see matches not opened while Inventory Watch is off.
- IBM Semeru appears in the component inventory, and a Trivy or Grype finding of the same JDK confirms and closes the
  Inventory Watch finding instead of standing beside it.

### Changed
- An issue rule's page shows one status per decision, and how many issues are fixed and still open.
- Security data is no longer called "hidden"; for example the scan report appendix reads "Categories Excluded by the
  Scan Policy".

## [0.9.7] - 2026-11-18

### Changed
- Dependency-Check findings are titled with the library and version instead of the scanned file name. Migration 273
  rewrites stored titles; finding identity and existing tracker issues do not change.

### Security
- Updated Python dependencies to fix 76 CVE findings:
  - `pillow` 13.0.0 (including CVE-2026-112900, CVE-2026-112393, CVE-2026-112403, CVE-2026-112398, CVE-2026-96639).
  - `pypdf` 7.0.1 (including CVE-2026-103000, CVE-2026-102998, CVE-2026-102999, CVE-2026-119203, CVE-2026-119209).
  - `authlib` 1.9.5 (including CVE-2026-96760, CVE-2026-114615, CVE-2026-114616, CVE-2026-116672).
  - `urllib3` 2.8.0 (CVE-2026-97689, CVE-2026-97687, CVE-2026-97688).
  - `joserfc` 1.8.0 (CVE-2026-119283, CVE-2026-119284).
  - `certifi` 2026.10.23 (GHSA-6q48-6c7w-9gw2) and `werkzeug` 3.1.9 (CVE-2026-102598).
- Added `Content-Security-Policy`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy` response headers.

## [0.9.6] - 2026-11-04

### Added
- CVE and advisory pages show closed findings with their state, the last closure date and the Projects.
- Issue rule decisions show each finding's current state and whether its issue is closed on the tracker.

### Changed
- Derived findings close only on evidence that the package was removed or replaced; a silent scanner keeps them open and
  a new inventory can reopen them. Migration 272 marks plain same-group Maven version assumptions as unverified.
- Derived language packages show the package class; migration 271 corrects stored ones.
- Scan readiness shows the last scan date and the database age at that scan, so an old scan with a fresh database no
  longer warns.

## [0.9.5] - 2026-10-31

### Added
- Derived findings have kind badges and a "Why this finding exists" card. Administrators can withdraw them from the
  finding page or for selected rows on Relocated risk.
- Inventory Watch can use CNA affected data through approved package mappings (off by default; migration 269).
- Environment PDF reports list up to 20,000 findings.
- Administrators and security administrators can start a dry-run issue rule from a CVE or CWE page.
- Audit log rows link to their targets, and new issue creation entries name the finding, rule and issue address.

### Changed
- Derived finding titles no longer carry an English suffix (migration 270).
- Configuration and Project changes are saved together with their audit rows, or not at all.
- The Integrations connections table fits narrow screens, and the Run scan target card has a new layout.
- Inventory Watch preview samples show the severity the finding would get.

### Fixed
- API v2 Project and Environment lists include Projects they used to miss and keep the token's Project scope.
- A failed, empty ZAP report no longer says that an API scan sent reads or writes.
- The parser builder no longer keeps trimming a request that stays too large.
- Running migrations 034 or 072 again no longer approves pending risk acceptances or relabels current imports.
- Scheduling a scan report and binding an image registry profile refuse a Project the form did not offer.

### Security
- The application image runs as a non-root user (UID and GID 10001), with temporary caches under `/tmp`. Set cluster
  security settings outside the image.

## [0.9.4] - 2026-10-26

### Added
- DAST scans can sign in first: a Product owner, admin or security admin adds a Keycloak scan client or scan user on the
  Hosts tab, and a ZAP scan definition uses it (migration 267). The secret is never shown again, and a refused login is
  not retried.
- DAST API scans from an OpenAPI 3.x or Swagger 2.0 document (an address on the target or a file in the repository, at
  most 768 KiB; migration 268). Only GET, HEAD and OPTIONS requests are sent unless writes are allowed with the host's
  active-scan permission and a confirmation.
- A "DAST by host" card on the Product page and findings by scanner class in the weekly report.
- Nessus and OpenVAS findings are routed by host-wide DAST routing rules.
- A default issue target for a Product and for the whole installation (migration 260).
- Administrators and the security team keep a list of approved issue targets, and Project owners choose only from it or
  their own repository (migration 261). Existing bindings outside the list keep working and are marked.
- User guide: authenticated DAST scans and API scans are described.

### Changed
- The security scorecard is a tab of the Profile; old `/developer/<id>` links open it.
- More Project and Environment pickers use the shared selector, and a choice the page did not offer is refused.
- Retroactive actions: the Inventory Watch scope is one list, and chosen Projects and Environments are now added
  together.
- CI upload health and Relocated risk use `product_id`; the old parameter names are still accepted for now.
- A scan that ends as dead letter shows why its tasks failed.
- Inventory Watch no longer opens a finding for a package found only in Dependency-Check's lock or requirements list
  when another scanner's installed package list does not hold it. Open findings are not closed.

### Fixed
- The image registry login Secret of a failed scan that waits for a retry is now removed from the cluster at once.

### Upgrade notes
- Apply the scan runner RBAC manifest: the dispatcher now needs to create, update and delete ConfigMaps in the scan
  namespace.
- Rebuild the runner image for authenticated and API DAST scans.

## [0.9.3] - 2026-10-25

### Added
- The ZAP image for DAST scans is set under Settings › Runner by an administrator: `MANUAL_SCAN_IMAGE__ZAP` and
  `MANUAL_SCAN_IMAGE_DIGEST__ZAP` (a digest is required). It counts at once, without a restart; an empty image keeps
  DAST off.

## [0.9.2] - 2026-10-25

### Added
- DAST scans run by the platform: Product owners list the hosts that may be scanned, and Project maintainers save a DAST
  scan definition (one web address, one Environment), passive by default. Active scans need the host's permission and a
  confirmation; IP addresses and localhost are refused, and only one DAST scan per host runs at a time.
- A DAST scan starts from Run scan, on a schedule or from CI. It is off until an administrator sets the ZAP image and
  adds ZAP to the scanners (migration 265); a run of the exact saved target closes findings it no longer sees.
- `POST /api/v3/scans/` accepts `definition=<name or id>` of a ZAP definition without `ref`, job answers have a `target`
  host field, and the definitions list includes ZAP. A developer's token cannot start a DAST scan.
- The CI wizard can write a GitLab CI call that runs a saved ZAP definition.
- ZAP updates its add-ons before a scan; the Outbound connections page lists this.
- The Profile page has an identity card and tabs, with open work, contributions, an activity calendar and recent
  actions.
- Administrators and security administrators can open another person's profile; each view is audited as
  `profile_viewed`, SIEM event id 1020 (migration 266).
- A preview page shows where automatic issue targets would send each Project's issues and can check the targets
  (`/config/issue-targets`, admin and sec_admin).

### Changed
- One Product, Project and Environment selector is used across scans, schedules, reports, issue rules, wizards, teams,
  metrics and list filters. Forms refuse an unknown id with 404 and a choice you may not use with 403.
- The metrics Product filter uses `product_type_id`; `type=` is still accepted for now.
- The Issues report Project filter lists every Project the table can show, including excluded Project types.
- Scan definition lists show "Run now" and "Schedule" for a DAST definition only to people who may start it, with the
  reason while ZAP is not set up.

### Security
- Page headers now escape plain text (hardening; no page was affected).

### Upgrade notes
- DAST scans need a rebuilt runner image. ZAP containers are limited by `MANUAL_SCAN_RESOURCES__ZAP__*`.

## [0.9.1] - 2026-10-25

### Added
- Delete a whole scan with its findings from a Project's import history, after a preview (maintainer, owner, admin or
  security admin).
- Move a whole scan to another Project of the same Product, for maintainers of both Projects, undoable until either side
  is scanned again (migration 264).
- Burp, Nuclei and GitLab DAST findings keep the request and the response, and a tracker issue for a DAST finding
  carries its evidence.
- The finding page of a scanner that never closes findings says whether the latest scan reported it.
- The DAST routing page says what happens with no rule and counts closed findings per unrouted path.

### Changed
- ZAP findings keep one identity across runs, site-wide header alerts are one finding per host, and "ZAP is Out of Date"
  is no longer a finding.
- One Product and Project selector on the API tokens, image registry, prioritization engine, Findings, Triage and My
  queue pages; the Findings filter offers only Projects you have access to.
- In the admin API token form, the Projects of a chosen Product show as covered.

### Fixed
- An auto-triage job no longer reports success for a review it did not write; a finding that cannot be reviewed shows
  "Not applicable" with the reason.
- A damaged ZAP report is rejected with a reason instead of an error page.
- A wrong id when saving a prioritization engine assignment is refused instead of failing with an error.

### Security
- Secrets in DAST evidence (headers, tokens, cookies, secret parameters) from ZAP, Burp, Nuclei, GitLab DAST, Nessus and
  OpenVAS are masked when a report is read. Findings stored earlier are masked at their next reimport.
- A new admin API token is shown once on its own page and is no longer kept in the session cookie.

### Upgrade notes
- The ZAP identity change opens every ZAP finding once as new at the next upload of each stream, and notes and decisions
  on the old findings are not carried over. Old findings close only if that upload may close findings
  (`close_old_findings=true`).

## [0.9.0] - 2026-10-25

### Added
- A Profile page (`/profile/`) with your account, your access and a button to the account console for password and
  two-step verification. My preferences moved there.
- Self-service API tokens, off by default (`SELF_SERVICE_TOKENS_ENABLED`): product owners and Project developers,
  maintainers and owners create read, import, gate and scan tokens for their own Products or Projects, at most five each
  and valid up to 365 days. A token stops working when its creator loses that access.
- Every API token can have an expiry date; creators of self-service tokens get an e-mail 14 days and 1 day before
  (migration 262).

### Changed
- Product names are unique regardless of letter case, and an upload finds a Product by name in any case (migration 263).
  If duplicates already exist, they are logged and the migration is retried at the next start.
- The scheduler runs only in its own pod, not in the web pods.

### Upgrade notes
- In Kubernetes, set `DISABLE_SCHEDULER=1` on the web pods and run a separate scheduler pod for the jobs.

Earlier versions were released before the project was published and are not listed here.
