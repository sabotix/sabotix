# Changelog

## [Unreleased]

## [0.9.18] - 2026-12-23

- Enter in a settings field saves; it used to delete a saved value of that section.
- A settings page asks before it drops unsaved changes.
- The header, the footer and the sign-in page link to the website, and an administrator can change the address.

### Added
- The page header (beside the help button), the page footer and the sign-in page link to the product's website by default, under the instance name. A new setting, **Website address** (`WEBSITE_URL`, Instance branding > Links, admin only), points the link elsewhere. The page itself sends no request there.

### Changed
- The "Source code link" section of Instance branding is now called "Links".

### Fixed
- Pressing Enter in a field of a settings section saves the section. It used to press the first **Reset** button and delete a saved value.
- On a settings page, saving one section no longer drops the unsaved changes of another without a word: the bar at the bottom says which changes are not saved and offers to save them, to continue without them, or to cancel.

## [0.9.17] - 2026-12-23

- A new installation asks an administrator once whether to download EPSS scores, the CISA KEV catalogue and security advisories, and starts at once.
- The EPSS and KEV downloads take far less memory, the nightly run included.
- Dependencies with known vulnerabilities are updated.

### Added
- A new installation asks an administrator whether to turn on the EPSS, CISA KEV and advisory downloads: what is downloaded, from where, how often and what is sent. "Turn on and download now" fetches at once instead of at the next 05:15; nothing is requested before the answer. An upgraded installation with one of the two switches off is asked once, and no setting changes by itself (INTEL-ON-01).
- The Compose acceptance run can answer the threat intelligence question and measure the first download (`scripts/compose_acceptance.py --with-threat-intel`): connections to other hosts before and after the answer, load times, web memory, `/tmp`, database growth, web workers and page answers. `--keycloak-image` names the Keycloak image of a run with `--image` (INTEL-ON-01 part G).

### Changed
- The landing page has a sitemap, a robots.txt, canonical addresses and an image for shared links (OSS-01).
- The shared account of a public demo sees the menus and pages a security administrator sees, administrator pages excepted, and changes nothing: one guard refuses every write outside a list of three (sign-in, sign-out, language) and every page not listed as open, with "This is a demo; changes are switched off." and a link to ask for a demo (`DEMO_REQUEST_URL`, chart value `demo.requestUrl`). Its stored role stays `manager`; names, e-mail addresses and API token prefixes of real accounts are taken out of what it is sent; it can neither make nor use an API token. The strip and the sign-in note say the account is limited. Nothing changes where `DEMO_SHARED_ACCOUNT` is not set (SITE-01).
- The landing page says in five lines what the product does, and marks the vulnerability story as interactive (OSS-01).
- The findings in the landing page's title keep growing and flood after 20 seconds; the seven decisions stay (OSS-01).
- The landing page opens with a Ferris wheel of famous CVEs; it can be paused (OSS-01).
- The landing page's first button opens the live demo (OSS-01).
- The landing page can link to the public repository with its star count, asked by the site and not by the reader's browser. Off until the repository is public (OSS-01).
- The public guide has the installation pages. While the published images cannot be pulled without a sign-in they carry a note, and the guide's header links to the public repository (OSS-01).

### Fixed
- The first threat intelligence download no longer takes about 1.4 GiB of memory: the EPSS and CISA KEV ingests read and write in chunks without one object per CVE, the same for the nightly run, Fetch now and uploads (INTEL-ON-01).
- The threat intelligence question is a list instead of a table, so the hosts are readable on a phone (INTEL-ON-01).
- Dependencies with known vulnerabilities are updated: flask 3.1.3, pypdf 7.4.2 and svglib 2.6.0 in the application, certifi 2026.11.20 in the scan runner, pymdown-extensions 11.0.1 in the documentation tools.
- `demo.sh status` no longer stops after the version line (SITE-01).
- `outside-check.sh` of the public demo asks again when a connection drops instead of stopping halfway (SITE-01).

## [0.9.16] - 2026-12-23

- The upgrade plan follows the live KEV list: packages with known exploited vulnerabilities are marked and rank higher.
- Docker Compose and the Helm charts run Keycloak 26.8.4 from an image of the product's own, with the sign-in theme inside.
- The installation guide, the Helm charts and the project rules are ready for the public release.

### Changed
- The Keycloak sign-in pages look like the project's website: its logo and brand colour, one card, larger fields and buttons, light and dark. The realm's display name is shown only when it is one of the operator's own (LOGIN-01).
- The project site has a new landing page and the Sabotix logo; it says far less and shows more (OSS-01).
- The public export carries the product name Sabotix, its addresses and contacts, compiled translations included (OSS-01).
- The landing page is in English and Turkish, with use cases, audit evidence and the feature list (OSS-01).
- Publishing of the landing page and the public user guide to Cloudflare is scripted, with a dry run by default that checks every file before anything is uploaded (OSS-01).
- The public user guide's screenshots show the name Sabotix: the public export carries its own set, taken from the exported tree (OSS-01).
- Added Helm charts for the dashboard and for the PostgreSQL, Keycloak, Valkey and optional Cloudflare tunnel it needs (`charts/`, SITE-01).
- The project site can take demo requests: a form with a privacy notice in English and Turkish, stored in Cloudflare D1 behind a spam check and deleted after 12 months. It is off until the publishing script is given the spam check key; while on, the public user guide shows a small dismissible link to it from the third page. The guide inside the product never does (OSS-01).
- The publishing script remembers the demo form settings, and the public guide answers `/sitemap.xml` at its root.
- The public repository's front page, contact address, checks and image build are ready for the first publication: a short README, workflows with pinned actions, and an export that passes them (OSS-01).
- The upgrade plan marks and ranks packages with known exploited vulnerabilities from the live KEV list; it read a flag that imports do not fill.
- Added the data of a public demo (`deploy/demo/`, SITE-01): a generator of scanner reports for an invented company, a
  guarded reset command that rebuilds the demo through the product's own import, an optional nightly CronJob in the
  chart (`demo.enabled`, off by default) and a Keycloak setup script for the shared read-only account. It carries AI
  reviews a model made beforehand; the demo itself calls no model.
- On a demo installation (`DEMO_SHARED_ACCOUNT` set) the shared account keeps its language in the visitor's session and
  is not shown the What's new window. Without the setting nothing changes (SITE-01).
- The installation part of the user guide is ready for the public release and still closed to the public site: a new "Install" page, Docker Compose with published images, Kubernetes with the two Helm charts, a scan runner with Docker, and supported versions. The installation pages alone may hold `docker`, `kubectl` and local addresses; a command names the release with `@APP_VERSION@` (OSS-01 R-09).
- The Docker Compose installation and the Helm charts run Keycloak 26.8.4 from an image of the product's own, with the sign-in theme inside; an existing Compose installation is upgraded at its next start (COMPOSE-01).
- Added the public demo installation on one AWS machine: Terraform, k3s with both charts, a Cloudflare tunnel without an open port, and one command each for a new release, opening, closing and removal (SITE-01).
- A new default logo and favicon in the sidebar, on the sign-in page and on error pages; a logo you uploaded stays (OSS-01).

## [0.9.15] - 2026-12-22

- The "Add a Project step by step" wizard takes a public repository without a source code connection (ONBOARD-01-F1).
- A new installation no longer shows Overdue jobs, or texts that do not apply to it, in its first hour.

### Changed
- **Add a Project step by step works without a source code connection (ONBOARD-01-F1).** While "Scan public repositories
  without a token" is on, the repository step takes the full https address of a public repository on github.com or
  gitlab.com and reads it without a token, under the same rules as a scan. The CI step says when the repository's host
  runs no GitLab CI jobs, and the result page has a "Run a scan now" button.
- The Environment form says "Repository address", and the bundled Semgrep rules texts are shorter; the old-image note is
  gone where a scan runner is used.

### Fixed
- Job health no longer shows a job as Overdue for a time before the installation existed.
- A finding says that threat intelligence is not loaded when the installation holds no EPSS or KEV data.
- The weekly brief no longer says the backlog is growing when discovery did not change.
- The Run scan form names Settings › Scans for a scanner that is off, and the guide names the Run now button.

## [0.9.14] - 2026-12-22

- A Run scan with Semgrep closes a finding only when the scan had its rule (SEMGREP-CLOSE-RULES-01).
- The user guide has a page on installing a scan runner, and 30 pages were checked against the product and corrected.
- A new account sees no older What's new entries; the onboarding wizard is now "Add a Project step by step".

- User guide: thirty pages last checked for 0.9.4 were compared with the code and corrected in English and Turkish, among
  them SIEM delivery (at least once, not exactly once), who sees which risk acceptances and false positives, report
  limits and the automatic false positive sources.
- Fixed: a Run scan with Semgrep closes a finding only when the run had that finding's rule (SEMGREP-CLOSE-RULES-01).
  A scan with the bundled rules used to close every `p/default` finding of the stream although nothing was fixed. The
  rules come from the report's own rule list; a report that lists none closes nothing (`no_rule_list`). Findings of a
  rule in `MANUAL_SCAN_SEMGREP_EXCLUDE_RULES` may still close. The scan page says how many findings stayed open for
  this reason. CI uploads are unchanged. Findings closed by earlier scans are not reopened by this change.
- Fixed: Connected features lists the Intel feed only where Vuln intelligence draws the Intel feed card, so the row no
  longer leads to a page without it.
- The breadcrumb of the parser pages says Parsers, like the menu, and the delete button of a risk acceptance has a name
  for screen readers.
- User guide: a new page, Install a scan runner (Docker Compose, another machine, Kubernetes, the first runner from the
  command line); Job health describes the settings encryption key card and `flask settings-secrets`.
- User guide: the installation pages no longer show unfinished placeholders, name the Scan dispatch choice and say where
  the images come from; the intel feed card rule and the glossary entry for Add a Project step by step are corrected.
- ONBOARD-01 (owner answers S1 to S5): a new account starts with the running release as dismissed, so What's new shows
  it no older release; the wizard "Onboard a customer" is now "Add a Project step by step" (same addresses); Vuln
  intelligence draws no Intel feed card while the feed address and licence key are not both set, unless a licence is in
  force or the build trusts a feed or licence key, so such an installation sets the feed up through `INTEL_FEED_URL` and
  `INTEL_FEED_LICENCE_KEY`.
- The OWASP category descriptions are now written in our own words; only the category names and identifiers are
  credited to OWASP (CC BY-SA 4.0) on the guide pages, the finding card and in the user guide (OSS-01 HK-4).
  The published security policy and CLA draft state what the response times are and that acceptance records
  are kept private (OSS-01 HK-5, HK-2).

## [0.9.13] - 2026-12-22

- New Administration > Setup checklist page and a clear "nothing here yet" state for an installation without Projects;
  AI review says when it is off or has no provider and names what it sends (ONBOARD-01).
- Run Scan can scan a public repository on github.com or gitlab.com without a token; off by default, needs a runner
  image built from this version (MS-PUBLIC-01).
- The dashboard can read encrypted settings (SEC-24, release A: read only; nothing is encrypted by itself yet).
- A Run Scan with Gitleaks on a repository without secrets succeeds instead of failing (GITLEAKS-CLEAN-01).
- The application image also builds from the official Python image in the published source tree (OSS-01 R-01).

- Docs: the internal developer notes no longer repeat what the code already says.
- Fixed: migration 061 reads the catalogue before adding its three columns to `n_environment`, so a healthy first
  start no longer writes three "column already exists" errors to the PostgreSQL log (OSS-01 G12 follow-up). A column
  that is really missing is still added, in a savepoint.
- Fixed: a Run Scan cloned without a token whose checkout step ends with exit code 2 (usually a scan runner image
  older than the `--anonymous` flag) shows one fixed sentence that names the likely cause and what to do, in the job
  reasons, the task reasons and the dead letter, instead of blaming the repository. The scan is still not retried.
- Fixed: the Connected features row for OpenRouter asks the same reader as the AI review calls, so a stored key that
  cannot be decrypted shows as not usable instead of "on" because another key sits in the environment.
- Tests: the DAST route-source fixtures and the tests that assert on them use the reserved name `example.com`
  instead of a real two-letter `.com` domain as placeholder host (no behaviour change). The made-up e-mail addresses of
  four sign-in test files moved to the same reserved name.
- Fixed: Run scan readiness no longer offers a Semgrep ConfigMap or claim, or names a scan pod, on an installation
  whose scan runner cannot use them (Docker Compose): there it names the two ways that exist (an own rules host, the
  Registry switch). The Grype database text in readiness and in Settings > Scans holds in Direct and in runner mode.
- Fixed: the Environment form refuses a type or status it does not offer (for example `CI/CD` or `In Progress`)
  instead of storing it as typed, which turned the Environment into a pentest scope and took its Project out of the
  Run scan picker. The options come from one list (`services/environment_values.py`); an existing row that holds
  another value can still be saved unchanged. Found by the Compose acceptance run.
- First setup (ONBOARD-01): a new installation now says what to do next. New page Administration > Setup
  checklist (`/config/setup`, administrators and security administrators): a list of items in three groups (what the
  first findings need, recommended, optional), each with its state read from the installation and a link to where it
  is set; nothing is stored and no item blocks anything. A card with the first three items appears on the Projects
  page until they are done or the person chooses "Do not show this card". The Projects, Products and Findings pages of an installation with no Project say that it is empty and what
  comes first (administrators get an "Add the first Project" button); an installation in use looks as before.
- AI review when it is not set up (ONBOARD-01): one display state for the whole product (`off`, `no_provider`,
  `ready`, `paused`). With AI review off or without a provider the finding page says so in one line (with a link to
  the settings for administrators) and shows no "Not yet reviewed" chip or review button that cannot work;
  Settings > AI review opens with a status band and a "What is sent" card that names the fields of a finding that
  leave the installation and which of them are masked; the Project and Environment lists and the risk acceptance list
  note that the AI scope has no effect while AI review is off; the weekly brief and Operations metrics replace their
  AI cards with one line when AI review is off and no review exists in the last 90 days. An installation that uses AI
  review sees no change and pays no extra statement.
- Guide (ONBOARD-01): new page "First setup"; the AI review settings page gains "A model you run yourself" and
  "Without AI review"; the Docker Compose page says what to set up after the first start.
- Build (OSS-01 R-01): the application image builds from the official Python image in the published source tree:
  Poetry 2.5.3 is installed from a hash lock in the build stages only when the base image has none, and never reaches
  the final image; the published base image is pinned by digest; the three images carry the product LICENSE and
  NOTICE in the published tree and the label `org.opencontainers.image.licenses`; the build Compose file no longer
  asks a registry for the images it builds and gives the scan runner image its release. The production build keeps
  its base image and its Poetry; the images gain two labels.
- Open source preparation (OSS-01 R-08, R-10 and legal quick fixes; internal tools and packaging, no change in
  behaviour): the export names every value the owner supplies on publication day as a placeholder entry of its rename
  map and fails while one is unfilled; the published guard set list drops test files the export does not publish; a
  new tool prepares a release in a local clone of the public repository and never pushes; the public README is up to
  date (scan runner, Compose, support). The written offers of the runner and sandbox images name the public contact
  address (`product.contact` in `third_party/manifest.json`, `--contact` on the three notices generators) and say that
  LICENSE and NOTICE are next to the notices file; the modified Keycloak template header states Apache-2.0 for the
  whole file; `THIRD_PARTY.md` beside the CycloneDX and Dependency-Check test fixtures. The secrets gate of the export
  ran for the first time: its 103 findings were classified one by one (none is a real credential), two were removed
  at the source, and the gate now takes allowances bound to the SHA-256 of the flagged line (never the text); a
  changed line, another rule, another file and an allowance that matches no finding all fail.
- Scans (MS-PUBLIC-01): Run Scan can scan a public repository on github.com or gitlab.com without a token. With the
  switch on (Settings > Scans > Runner, `MANUAL_SCAN_PUBLIC_CLONE_ENABLED`; off by default, on in the Docker Compose
  installation) a Project on one of these two hosts that has no connection is cloned anonymously: the dashboard first
  asks the host, without a credential, whether the repository is public, the clone is https only, follows no
  redirect and prints no git output, and the scan carries the chip "Cloned without a token". A host with a connection
  never takes this path, a private repository is refused with a fixed sentence, and the repository address rules
  (SEC-14) are unchanged. The outbound registry lists the two hosts under `public_repositories`. Needs a runner image
  built from this version: the runner clones without a credential only when the job says `--anonymous`, so an older
  image refuses such a scan, and a missing token on any other scan clones nothing. Hardened after an independent
  security review before release: the in-process runner checks the address of the dashboard's own tokenless jobs; the
  tokenless clone takes no abbreviated option, checks its arguments and reads no system or user git configuration;
  Trivy, Grype and Syft read no configuration file from a repository cloned without a token; a connection saved for
  the host after the scan was queued ends the scan at dispatch with its own sentence; a GitLab file listing refused
  after its first page is a refusal; log masking reads no clone credential for such a scan.
- Open source preparation (OSS-01 R-06 and R-07, internal tool, not shipped in the product): the export's reference
  check also counts a path that matches a private pattern when no such file exists, and a published file that names
  the overlay directory; the design mock folder is no longer published; the published secret scanner configuration
  drops allowlist paths that match no published file; release notes up to 0.9.0 no longer name private scripts or
  describe who decided or where something was run. No change in behaviour.

- Settings secrets (SEC-24, release A: read only): the dashboard can read a setting stored encrypted (`sealed:v1:...`)
  under a key from the environment, `SETTINGS_ENCRYPTION_KEY` (64 hexadecimal characters; optional in this version).
  Nothing is encrypted by itself yet. A value that cannot be opened (no key, another key, damaged) is never used as
  text: ordinary readers see the setting as not set, and the readers of secrets (scan clone, connections, report
  signing, mail, Test buttons, reveal) stop with one fixed sentence and a log line that names the setting and the
  reason, never the value. New command `flask settings-secrets status|seal|unseal|forget` (names and counts only, one
  audit row per run), a card on Administration > Job health for administrators, and the Docker Compose installation
  generates the key at its first start. An installation without the key and without encrypted values behaves as
  before. The next version (release B) encrypts on write and requires the key in production mode. Hardened after an
  independent review before release: a stored value that cannot be read answers the caller's default and never
  another credential (SMTP password, time stamp server password, OpenRouter key, legacy GitHub and Azure DevOps
  tokens), the application starts when no sealed row opens, `settings-secrets` treats as secrets only the rows the
  code declares secret, and a typed value that starts with `sealed:` is refused on every write path.
- Fixed (OSS-01 G12): the first start on an empty database no longer fills the log with errors. The boot asks once
  whether the settings table exists and, when it does not, takes its boot settings from the environment without
  sending the reads that failed (24 "relation system_setting does not exist" errors with four workers); migration 041
  checks the catalogue before adding its three columns. An existing installation sends one extra catalogue read per
  process start; any other database error is logged as before.
- Fixed (GITLEAKS-CLEAN-01): a Run Scan with Gitleaks on a repository with no secrets no longer ends as failed. When
  the runner reports the scanner's exit code 0, the empty report counts as a complete clean scan and closes the
  stream's earlier secrets like any other Run Scan; an empty report without that proof (an upload from CI, a failed
  or cut-off run) is still not trusted and closes nothing. No new runner image is needed.
- Source code link (OSS-01 R-02): new setting `SOURCE_CODE_URL` (Administration > Instance branding, "Source code
  address"). When an address is set, the page footer shows the licence and a "Source code" link; with no address the
  footer is unchanged.
- Scan readiness messages (OSS-01 R-05) now tell the operator to fill the scanner database volume with the runner
  image's `scanner-data-update` command or its bundled export tool, instead of naming a script path.
- Open source preparation (OSS-01 R-03, R-04; packaging and tests, no change in behaviour): `pyproject.toml` declares
  `AGPL-3.0-only`; the third-party notices and the written offer of the three images speak of the product's licence
  and of the NOTICE file instead of a licence agreement or a support contract; tests and two guide pages use neutral
  example names; the default image tags of the Docker Compose files follow the product version, and a test pins that.

## [0.9.12] - 2026-12-22

- Scan runners (RUNNER-01): Run Scan can be executed by a pull runner, as GitLab Runner works. An administrator
  creates a runner under Settings > Runners (name, tags, pause, token reset, delete; the token is shown once and only
  its SHA-256 is stored; every change is audited) and chooses who starts scans under Settings > Scans > Runner > Scan
  dispatch (`MANUAL_SCAN_DISPATCH_MODE`: Direct, the default, or Scan runners). Migration `274` adds the
  `scan_runner` table and nullable columns on manual scan jobs and log archives; additive, nothing is backfilled.
  **Scans keep starting as Kubernetes Jobs (Direct) until an administrator switches the mode; nothing
  changes for scans by upgrading.**
- Runner API and agent: the runner endpoints are under `/api/runner/v1` (contract in `docs/runner-protocol.md`:
  verify, token reset, job request, state report, log by stage). A runner is given only a scan it can run, by its
  tags, scanners and scanner data, under a row lock so two runners never get one scan. A lost runner's scan is retried
  within its attempt budget and a queued scan no runner takes ends at its deadline with a fixed sentence. The runner
  image gains `register`, `run` and `reset-token`, an `in-process` executor (Docker Compose) and a `kubernetes`
  executor (a Job per scan with a Lease per runner, so a replacement pod never deletes the scan its predecessor
  runs). In `cache` mode a runner keeps its own scanner data and announces a scanner only once its data is complete.
- Runner pages: in Scan runners mode the Run scan readiness card shows a Scan runner row in place of the namespace,
  callback, image and Kubernetes rows; the scan page names the runner and says why a queued scan waits; Job Health
  shows a runner summary and the scanner data age the runners announce. A DAST scan starts only if a runner carries
  the `dast` tag and has ZAP. A Kubernetes job is the same as before, byte for byte. Only an `admin` opens Runners.
- Scans: Settings > Scans has a `ZAP (DAST)` box, and a save no longer drops a scanner name the page has no box for
  (ZAP was dropped). A scan that failed once and then succeeded, or is running its retry, shows the earlier error
  as "Attempt 1 ended: ..." in a neutral band, not as a red failure. A Trivy Image scan of an image the registry
  does not have says so and ends at once instead of blaming the database or the login. A report upload that met a
  PostgreSQL deadlock is retried in the request and answered 503 when it persists, instead of being refused for five
  minutes (both scan paths). A scan that fails within seconds keeps its log, and a Kubernetes runner fails a pod that
  can never start with a sentence naming the step and the reason. A Trivy Image scan with a scanner database volume
  no longer fails on its layer cache (`--cache-backend memory`). Five readiness texts about the runner namespace now
  have Turkish.
- Grype (MS-GRYPE-01): Anchore Grype 0.122.1 is a Run scan scanner, off until `Grype` is added to
  `MANUAL_SCAN_SCANNERS`. It scans one directory scope with the test directories excluded like Trivy, imports as
  `Anchore Grype` in its own stream and keeps its 3.5 GiB database in a pod volume of its own. It is refused while the
  intel feed is on or a scanner database volume is set, and needs egress to `grype.anchore.io:443` otherwise. The
  runner image has to be rebuilt and pinned before Grype is enabled.
- Docker Compose installation (COMPOSE-01): `deploy/compose/compose.yml` runs the dashboard, scheduler, PostgreSQL,
  Valkey, Keycloak 26.5.7 (pinned by digest; realm imported on the first start, first administrator `admin` with a
  generated temporary password) and the instance scan runner on one machine, on `127.0.0.1:8080`. Every password is
  generated on first start. The first start switches Run scan on for Trivy, Semgrep and Gitleaks
  (`flask scan-runner create --enable-scans`, audited, only when the runner is created); `--profile dast` adds a ZAP
  runner. `scripts/compose_acceptance.py` brings it up and checks it, and the guide has a page "Try with Docker
  Compose" (English and Turkish). The scan runner image now builds for linux/arm64 as well as linux/amd64
  (nothing changes for amd64 installations).
- Reliability: a signed-in browser no longer gets a 500 when the session store (Valkey) is down, restarting or holds
  an unreadable record; the request is treated as signed out and a sign-in is never granted without the store. The
  session store client has socket timeouts (2 s to connect, 3 s for an answer). A page reads the installed licence
  state once per request.
- Licence and intel feed: an installation without a licence, an intel feed or the included AI service no longer reads
  false claims. The Licence page says no licence is required; the sidebar lists Licence only while one is installed
  or required; the AI review tab shows the included AI service card only once the feed address and key are set; Vuln
  intelligence shows its "no signing key yet" notices, and Settings > Vuln intelligence its Licence section, only when
  the feed is set up or a licence is installed or required.
- Security and upgrade notes (OSS-01): migration 001 no longer gives the admin role to a fixed user name or e-mail
  address; a fresh installation takes its first administrator from the Keycloak `admin` group (installations that
  applied migration 001 are not affected). `MANUAL_SCAN_NAMESPACE` has no default any more and migration 108 no
  longer seeds it: until it is set, scans report not ready and no Kubernetes call is made. Confirm that a
  `MANUAL_SCAN_NAMESPACE` row exists before upgrading an installation that runs scans in Kubernetes.
- Build and image: the application image carries the Keycloak login theme JAR, built in its own stage of
  `.docker/Dockerfile` (the stage needs bash and python3 in the base image), and the third-party notices cover the
  Keycloak template, the MITRE CWE terms and the CycloneDX and Dependency-Check fixture schemas. Building the
  application image no longer fails on the Keycloak template entry.
- Open source preparation (OSS-01, not shipped in the product): export tool, neutral example names and synthetic
  fixtures in tests and comments, secret scan configuration, a public landing page draft and documentation of what
  works without a licence, a feed or the included AI service. No change in behaviour.
- After the deploy (administrator, optional): create a runner and switch Scan dispatch only when runner scans are
  wanted. Before enabling Grype, rebuild and pin the scan runner image (`MANUAL_SCAN_AGENT_IMAGE` and its digest).
  A Kubernetes runner announces `Unschedulable` only with a rebuilt runner image. Not applied anywhere but the
  acceptance cluster: the runner RBAC, admission policy and build sandbox policy drafts.
- Scans (the direct path, the default mode, MS-DIRECT-STUCK-01): a scan whose pod can never start (an image that
  cannot be pulled, a missing Secret or volume, no node that can take it) no longer holds its slot until the whole
  time limit runs out. The sweep ends the attempt at the times the scan runner uses (at once, 120 s or 600 s by
  reason), deletes the Kubernetes Job, shows the fixed sentence and lets the existing retry rule decide.

- Scans (MS-GRYPE-01, parts 1 and 2): Anchore Grype 0.122.1 becomes a Run scan scanner, off until `Grype` is added to
  `MANUAL_SCAN_SCANNERS`. The scan runner image carries it (checksum pinned, notices and Go module licence tables read
  again; build checked with `grype version`). A Grype task scans one directory scope with the test directories
  excluded like Trivy's, delivers `grype_report` and imports it as `Anchore Grype` in its own stream. Its database
  (3.5 GiB unpacked) goes into a pod volume of its own (6Gi limit, a code constant, mounted only in the Grype
  container) and its storage limit is 8Gi. While the intel feed is on or a scanner database volume is set a Grype
  scan is refused with a sentence (no offline database yet); the runner needs egress to `grype.anchore.io:443`
  otherwise. Failure sentences for no disk space, a database that is too old or not downloaded. No user-visible
  option, no migration. The runner image has to be rebuilt and pinned before Grype is enabled.

- Open source preparation (OSS-01 part 4a, internal tool, not shipped in the product): the export tool builds
  the public source tree from one commit of the private repository. Every tracked path is classified as public,
  private or needs-decision, and an unclassified path stops the export. It applies a rename map (the brand entry is
  unset) and copies a directory of public-only files over the root, then checks the result for forbidden names, secrets (gitleaks
  when present), references to excluded paths, internal base images and CI includes, and lists large or binary
  files. It never writes inside a git repository. That directory holds the first drafts of the public project
  files (OSS-01 part 9).

- Third-party notices (OSS-01 part 6b): the MITRE CWE Terms of Use and copyright line, the change notice on the
  modified Keycloak `template.ftl` (Apache-2.0 text also inside the theme JAR) and the Apache-2.0 texts and
  attribution for the CycloneDX and Dependency-Check fixture schemas are in the tree and in the generated application
  notices (new manifest list `bundled_files`). A stale row in the parser fixture table is removed. No behaviour
  change.

- Open source preparation (OSS-01 part 4c, no code change): comments, docstrings, documents and design mocks use
  neutral example names and keep only the task id of a private plan. The export tool rewrites plan paths in code and
  the application base image at export time, has a measurement-only working tree mode, reads only the metadata of PNG
  files and accepts a vendored copy for an import. Its own tests are private.
- Open source preparation (OSS-01 part 4d, tests only): the scanner-field, scan-metadata, Fortify description, PCI-tag
  and parser tests run on hand-written synthetic reports under `tests/fixtures/synthetic_reports/`. The variants that
  read the real reports live in `*_real_reports.py` files, which stay private and name the reason when they skip. The
  two test classes that load a one-off maintenance script moved into their own files. Personal names, addresses and the
  personal image namespace in tests are replaced with reserved example values.
- Open source preparation (OSS-01 part 4e, no behaviour change): 41 comments and docstrings and four help strings
  state the rule itself instead of pointing at the private agent instructions. The company and internal-name patterns
  of the user guide lint and of `tests/test_no_company_names_in_ui.py` moved to a private pattern file, which `docs_lint.load_patterns` reads when it exists.
  `docs/manual-scan-runner-runbook.md` keeps the procedure with neutral values; the record of one deployment moved to
  a private internal folder. `userdocs/inventory.json` still has to be regenerated for three of the help strings.
- Security (OSS-01 part 4f): migration 001 no longer gives the admin role to a fixed user name or e-mail address. On a
  fresh installation the first administrator comes only from the Keycloak `admin` group. Installations that already
  applied migration 001 are not affected.

- Manual scans (OSS-01 part 4h): the runner namespace (`MANUAL_SCAN_NAMESPACE`) has no default any more. Until it
  is set, the readiness check reports scans as not ready, nothing is dispatched and no Kubernetes call is made with a
  guessed namespace; the pod's own namespace no longer stands in for it, and migration 108 no longer seeds it.
  **Upgrade note:** an installation that has the stored setting is unaffected. Confirm that a `MANUAL_SCAN_NAMESPACE`
  row exists before upgrading; without it manual scans report not ready until the setting is saved.

- Open source preparation (OSS-01 part 4g, tests only): internal company, host, namespace, product and project names
  used as example data in 91 test files are replaced by neutral names (`contoso`, `northwind`, `fabrikam`,
  `*.example.com`). The generated CI goldens, the tests whose subject is such a name and the fixtures keep theirs for a
  later slice.
- Open source preparation (OSS-01 part 4j, internal tool, not shipped): the public export can cut `CHANGELOG.md` at
  export time. `first_public_version` in the export tool's rename configuration names the oldest version that stays; empty
  (the shipped value) exports the file whole. A version without a heading refuses the export.
- Open source preparation (OSS-01 part 9b, not shipped in the product): first draft of the public landing page under
  `site/landing/`, a static page with no request to another origin and the interactive "If I were a vulnerability"
  story with four endings.

- Open source preparation (OSS-01 part 4i, tests only): no test in the public tree imports or reads a path the export
  leaves out. 29 test modules of the feed producer, the internal CI file and private documents are private; 50 tests
  of 18 public modules moved verbatim into `tests/test_<name>_private.py`; mentions of private files in comments are
  reworded; the guard set check skips entries marked `PRIVATE-TREE:`.

- Open source preparation (OSS-01 part 4l, internal tool, not shipped): the forbidden-name gate of the export tool
  accepts a few named hits as data (category, one exact exported path, an expression the whole line must satisfy, a
  reason). Allowed hits are listed in the report and do not fail; a loose allowance is refused when it is loaded.
  Three allowances cover the lines where the maintainer publishes under his own name.

- Documentation (OSS-01 part 6c, no code change): the user guide and the public README say what works without a
  licence, an intel feed or the included AI service. Install guide, AI review, finding, sources and scan pages in
  English and Turkish; a README section on running without any hosted service.

- Fixed (OSS-01 part 6d): an installation without a licence, an intel feed or the included AI service no longer
  reads false claims. The Licence page says no licence is required instead of "needs a licence to run"; the sidebar
  lists Licence only while a licence is installed or required (the page stays at its address); the AI review tab shows
  the included AI service card only once the feed address and key are set; Vuln Intelligence shows the "no signing key
  yet" notices only when the feed is set up or a licence is in force. The guide and the public README follow.

- Open source preparation (OSS-01 part 4m, no change in behaviour): comments, documents and note fields no longer
  point at files that are not part of the repository, and tests no longer use internal names as example data. The
  network guide now names the scanner database export script by its copy under `scan-runner/vendor/` and says it runs
  in the runner image; it used to say the application image, which does not hold it.

- Security (OSS-01 part 5c, tests and configuration only): the tree prepared for publication passes a gitleaks scan
  with the repository's configuration. Test values that only needed an opaque string were replaced by plainly invented
  ones; tests that need the real shape of a token are listed one by one in `.gitleaks.toml`, with the rules they apply
  to. The secret scan workflow of the public repository pins gitleaks 8.30.1.
- Open source preparation (OSS-01 part 4n, tests, documents and the internal tool; no change in behaviour): the
  expected outputs of the CI generator tests carry the example product name the tests render with; the security
  policy and the code of conduct name the address for private reports; the user guide inventory is regenerated; the
  catalogue rewrite tool and its test are left out of the published tree.
- Changed (OSS-01 part 6e): Settings › Vuln intelligence no longer shows the Licence section on an installation where
  a licence cannot matter. It is shown only when a licence is installed or required, or when the version trusts a
  licence-signing key. The licence page and the upload route are unchanged.
- Open source preparation (OSS-01 part 9d, not shipped in the product): the landing page draft follows the product
  presentation outside the story, kept to what the open edition does: the problem, the import-to-decision flow with
  who acts at each step, the finding lifecycle, the limits of automation, a measured-accuracy section with its scope,
  offline threat intelligence, code findings and self-hosting. The security contact is an e-mail address and the
  support section lists ways to help.

- Open source preparation (OSS-01 part 9c, not shipped in the product): the landing page draft carries the interactive
  story "If you were a vulnerability". The reader picks one of four findings (a Python, a Maven, an npm and a code
  finding) and at each step chooses what is true of it; a simulated Findings screen beside it shows the effect, and the
  walk ends in one of ten outcomes. It works from the keyboard, respects reduced motion, loads nothing from outside
  the page and falls back to a plain list without JavaScript. Its facts were checked against the code and corrected.
  All text lives in one data file per language; only English exists so far.

- Open source preparation (OSS-01 part 9e, not shipped in the product): the landing page draft is cut from about 3,600
  words outside the interactive story to under 900, in six sections. How it works is seven one-line steps with who
  acts at each; the measured accuracy figures are tiles with their scope stated; features are six short cards;
  running, licence, vulnerability reporting and support take a few lines each. Six screenshots the page no longer
  uses are removed.
- Open source preparation (OSS-01, not shipped in the product): the tool that builds the content index carried by
  the intel feed is classified as part of the feed producer and stays out of the public tree; one question is left
  open in the export manifest.
- Fixed: five readiness texts about the runner namespace had no Turkish and were shown in English in the Turkish
  interface.
- Fixed: a page reads the installed licence state at most once per request, also when the shared cache is off or
  cold. The sidebar and the licence band each made their own database read, so pages ran extra queries.
- Refactor (RUNNER-01 part 1.3a): scan dispatch is split into a preparation step (the checks, the claim, the attempt,
  the slot and the task reset) and the Kubernetes submission, with no change in behaviour, so that the coming pull
  runner can reuse the same preparation.
- Scan runners (RUNNER-01 part 1.1, not used yet): a registry for the runners of an installation. An administrator
  creates a runner and gets a token that is shown once; only its SHA-256 is stored. A runner has a name, tags, a
  paused state and a computed status (never contacted, online, offline, stale); token reset and deletion are written
  to the audit log in the same commit as the change. Migration `274` adds the `scan_runner` table and nullable
  columns on manual scan jobs. No endpoint, no page and no change to how scans are dispatched yet.
- Scan runners (RUNNER-01 part 1.2): Settings > Runners for administrators. Create a scan runner, see its status, last
  contact, reported version and the jobs in its hands, edit its name and tags, pause or resume it, reset its token
  and delete it. A new token is shown once and never again. Only administrators can open the page. No runner can
  take a job yet.
- Scan runners (RUNNER-01 part 2.1): the runner image gains the commands `register`, `run` and `reset-token`. The
  runner verifies its token with the dashboard and polls for scan jobs with back-off, runs one job at a time, reports
  its state, sends the log per stage with byte offsets and masking, stops on cancel and finishes the current job on
  SIGTERM. No executor is included yet, so `run` does not scan.
- Scan runners (RUNNER-01 part 1.3): a new administrator setting, Scan dispatch (`MANUAL_SCAN_DISPATCH_MODE`, default
  Direct), and the first runner endpoints under `/api/runner/v1` (verify, token reset, job request). In Runners mode a
  registered runner is given the next scan it can run, by its tags, scanners and scanner data mode, under a row lock
  so two runners never get the same scan; the feed and licence rules apply as on the direct path. In Direct mode
  nothing changes. Runners mode is not usable yet: job state reports and reconciliation come in the next part.
- Scan runners (RUNNER-01 part 1.4): a runner can report a scan's state and send its log by stage. Scans a runner
  holds are reconciled from its reports and its lease, without the cluster: a lease the runner never acknowledged
  costs no attempt, a lost runner's scan is retried within its attempt budget, a queued scan no runner takes ends at
  its deadline with a fixed sentence, and a cancel waits for the runner to confirm. Direct dispatch is unchanged.
- Scan runners (RUNNER-01 part 2.2): the `in-process` executor runs repository scans as child processes inside the
  runner container, for Docker Compose. Each step runs as the scanner user with a cleaned environment; the clone and
  job tokens reach only the checkout and upload steps; every process of a scan is stopped and checked between steps.
- Scan runners (RUNNER-01 part 2.3): `flask scan-runner create --name <name> [--tag <tag> ...] --token-file <path>`
  creates the installation's first runner without a page and writes its token to a private file; running it again
  does nothing, or writes a new token when the file no longer holds a valid one. A Docker Compose fragment for the
  runner is added, and the runner image carries the runner agent and reports its version. The image has not been
  built with these changes yet.
- Scan runners (RUNNER-01 part 1.5): in Runners dispatch mode the Run scan readiness card shows a Scan runner row
  (none exists, all paused, none online, no online runner fits the scan, ready) in place of the namespace, callback,
  runner image and Kubernetes rows. The scan page names the runner that took a scan and when, says why a queued scan
  waits and until when, and shows the stored runner failure sentence; the log of a runner scan is served from the
  runner's archived stages. Only administrators get the link to the Runners page. Direct mode is unchanged, except
  that the Run scan form reads one more setting.
- Scan runners (RUNNER-01): the dashboard and the runner now speak one checked contract, documented in
  `docs/runner-protocol.md`. The runner adds its own callback address, takes credential directories from the job
  within allowed roots, and announces only the scanners it can run, so it is never given a scan it cannot run (the
  Compose runner does not run Grype or Dependency-Check). A locked licence no longer looks like a refused token,
  and a successful scan no longer ends with the runner told that its job was taken away.
- Scan runners (RUNNER-01): the user guide has a Scan runners page (Administration, English and Turkish) with Help
  links from the Runners screens, and the agent rules for manual scans have a runners section.
- Run Scan (RUNNER-01 part 4.1): the scan Job manifest, its admission check and its Secret and ConfigMap bodies are
  rendered by pure, standard-library-only functions (`services/k8s_job_render.py`), so the scan runner can take them
  over later. Every Job is the same as before, byte for byte.
- Scan runners (RUNNER-01 part 2.4): a runner that runs scanners in its own container can keep its own scanner
  data. In `cache` mode (the default of the Compose runner) it downloads the Trivy databases, the OSV-Scanner dumps
  and the Grype database while it is idle, refreshes them when they are more than a day old, and announces Trivy,
  OSV-Scanner and Grype only once their data is complete; scans read that data and download nothing. The refresh
  runs in the background, so the runner stays online and scans that need no database are not held up. With the
  intel feed on, the runner downloads nothing and the scanner data updater (Compose profile `feed`) fills the same
  volume. Dependency-Check still does not run on this kind of runner. The downloads are listed under Outbound
  connections.
- Scan runners (RUNNER-01 part 1.5b): Job Health shows a runner summary (online runners, jobs in their hands, scans
  waiting) with a warning when scans wait and no runner is online. The Runners form says what the `dast` and
  `build-sandbox` tags mean, and the list marks a runner whose `build-sandbox` tag has no effect.
  `scripts/runner_protocol_probe.py` is a small stand-in runner for checking the runner API of an installation.
- DAST scans (RUNNER-01 part 3.2): when scans go to runners, a DAST scan starts only if a runner carries the `dast`
  tag and has ZAP; the DAST page and the readiness card say so when none does, with a link to Runners for an
  administrator. An installation whose runner keeps the ZAP image in its own configuration no longer needs the ZAP
  image setting to pass the readiness check (the job itself still asks for it until the DAST runner part).
- Docker Compose installation (COMPOSE-01 part K1): `deploy/compose/compose.yml` starts the dashboard, its
  scheduler, PostgreSQL and Valkey on one machine that has only Docker, on `127.0.0.1:8080`. Every password is
  generated on first start and kept for the life of the installation; none is written in a file a person edits.
  Sign-in is not set up yet (Keycloak comes in the next part). Run under Docker on an arm64 machine: the first
  start took 23 seconds and the dashboard answered after 13.
- Run Scan (RUNNER-01 part 4.2a): the job answer for a runner that runs scans as Kubernetes pods carries a `pod`
  description (labels, annotations, volumes, and per step the mounts, variables and requests and limits), enough to
  rebuild today's scan Job byte for byte. Scanner requests and limits and the build volume size are part of the job
  plan. Every Job the dashboard creates today is the same as before, and the answer for other runners is unchanged.
- Docker Compose installation (COMPOSE-01 part K3, first half): `scripts/compose_acceptance.py` brings the
  installation up and checks it (readiness, no secret value in `docker inspect`, the database role, the published
  port, the logs), then `down` and `up`, the backup command with a restore into an empty second installation, and
  removal; it writes an evidence file with times, versions and `docker stats`. Its sign-in and import steps wait
  for Keycloak.
- Third-party notices: the application image build no longer fails on the Keycloak login template entry (the image
  does not carry the theme sources; the entry is optional and its notice is written wherever the file is).
- DAST scans with Docker Compose (RUNNER-01 part 3.1): `docker compose --profile dast up` starts a scan runner
  inside the pinned ZAP image, so a Compose installation can run DAST (ZAP) scans; without the profile no ZAP image
  is pulled. The runner refuses a target on a private or internal address unless its networks are listed in
  `SCAN_RUNNER_ALLOWED_TARGET_CIDRS` (or `SCAN_RUNNER_ALLOW_PRIVATE_TARGETS` is set). The dashboard no longer needs
  the ZAP image setting when such a runner takes the DAST scans. `flask scan-runner create` has
  `--no-run-untagged` for a runner that takes only the jobs which ask for its tags. Not run with a real ZAP yet.
- Fixed: building the application image with `deploy/compose/build.compose.yml` failed on an empty build cache with
  `image "...": already exists`, because three services built the same tag at the same time. Only `web` builds now;
  `init` and `scheduler` run the image by name. Found by the first acceptance run on amd64 (COMPOSE-01).
- Scan runner: the `kubernetes` executor (RUNNER-01 part 4.2b). A runner in the cluster runs a leased job as the
  same Job the dashboard creates today, plus its own label `secops.io/runner`. It checks the job against its own
  configuration before anything is created, reports container states and logs, reports a cancel only once the Job
  is seen gone, and at start removes only what it left behind itself. Configured through `SCAN_RUNNER_NAMESPACE`,
  `SCAN_RUNNER_IMAGE` and related variables. Not run in a cluster yet; nothing is deployed, the direct path is
  unchanged.
- Docker Compose installation: sign-in (COMPOSE-01 part K2). The Compose installation runs Keycloak 26.5.7, pinned
  by digest, and imports a realm on its first start: the client `dashboard`, the four role groups, the login theme,
  no self-registration, and a first administrator `admin` with a generated temporary password
  (`docker compose run --rm init show`) that must be changed at the first sign-in. The browser and the dashboard use
  one Keycloak address, `http://keycloak.localhost:8081`.
- The application image carries the Keycloak login theme JAR, built in its own stage of `.docker/Dockerfile`; the
  final stage takes its tree from a `tree` stage, so no theme source enters a layer. The third-party notices name
  the Keycloak template inside the JAR, and the entry is strict again. This changes the production image build
  (the theme stage needs bash and python3 in the base image): not built on the real base image yet.
- Scans: in runner dispatch mode the scanner data updater row of the readiness card and the Job Health card show
  the oldest scanner data age the online runners announce (new optional runner feature `scanner_data_updated`; the
  runner contract is unchanged), instead of reading the updater CronJob. Direct mode is unchanged. A Kubernetes
  runner announces an age only when the volume's `.state` directory is mounted read-only in its pod
  (`SCAN_RUNNER_SCANNER_DATA_STATUS_DIR`). (RUNNER-01 part 4.3)
- Docker Compose acceptance run: sign-in and restore (COMPOSE-01 part K3). `scripts/compose_acceptance.py
  --with-sign-in` walks Keycloak's own pages with plain HTTP: it changes the first administrator's temporary
  password, creates a Product, a Project and an import token, and uploads the fixture report. It expects the
  dashboard and Keycloak ports (new `--keycloak-port`) and can build under its own tag (`--build-tag`). The backup
  check names the one raw value a database dump holds, the Keycloak client secret, and fails on any other. The
  restore puts the secrets in place before the first start: without them a restored installation cannot start.
- Docker Compose installation (COMPOSE-01 part K4): the guide has a page for trying the product with Compose
  (`install/try-with-docker-compose`, English and Turkish, not on the public site yet). It starts with what the
  installation is not, then covers start, first sign-in, settings, data, stop and start, upgrade, backup, restore,
  removal and what leaves the machine. New `init import-secrets` command: it puts the raw secret values of an
  exported backup into a fresh installation before its first start, refuses when raw values already exist, and
  accepts only the eight files `export-secrets` writes. Supported versions list PostgreSQL 18.7, Valkey 8.1.13 and
  Docker 29.1.3 with Compose 2.40.3.
- Docker Compose installation (COMPOSE-01 part K5): the scan runner is part of the installation.
  `docker compose up -d --wait` also creates the instance runner (`runner-init`, `flask scan-runner create`), writes
  its token to the `runner-secrets` volume and starts `runner`, which reaches only `web` (not PostgreSQL, Valkey or
  Keycloak). The first start switches Run Scan on: `flask scan-runner create --enable-scans Trivy,Semgrep,Gitleaks`
  sets `MANUAL_SCAN_ENABLED` and `MANUAL_SCAN_SCANNERS` in the transaction that creates the runner, with a
  `settings_update` audit row, and does nothing when the runner already exists, so an administrator's later choice
  is kept. `build.compose.yml` builds the runner image from `scan-runner/` for linux/amd64. No scan has run in a
  Compose installation yet.
- The scan runner keeps its system id in a file (`SCAN_RUNNER_SYSTEM_ID_FILE`, or `system_id_file` in its
  configuration), which the Compose runner puts on its data volume, so a restart no longer starts with a new id.
- Docker Compose installation: Keycloak no longer connects to another host on its first start
  (`LIQUIBASE_ANALYTICS_ENABLED=false`; the library that creates its tables sent anonymous usage figures).
- Fixed: a signed-in browser no longer gets a 500 when the session store (Valkey) is down, has just restarted or
  holds an unreadable record. The request is treated as signed out (sign-in redirect for a page, 401 for an API
  route), one warning is logged without session content, and a sign-in is never stored or granted without the store
  (`utils/session_store_guard.py`).
- The session store client has socket timeouts (2 s to connect, 3 s for an answer, constants): a Valkey that accepts
  the connection and never answers no longer holds a web worker; the request is treated as signed out.
- RUNNER-01: `build_plan` checks its Job through `admission_violations_for`, the same derivation of the checked
  names (feed login, build and ZAP images, Secrets, ConfigMap) that the direct path and the Kubernetes runner use,
  instead of a second hand-written one. No verdict changes; the refusal sentence is unchanged.
- scan-runner image: builds for linux/arm64 as well as linux/amd64 (RUNNER-ARM64-01). Every scanner but
  Dependency-Check has a second pinned SHA-256 for its arm64 file of the same version, chosen by the build's
  architecture; the build still stops on any other architecture and on a digest mismatch. The amd64 image is
  unchanged (same files, same digests) and nothing changes for amd64 installations. Docker Compose builds the runner for the
  machine's own platform, so the installation starts on arm64 machines without emulation. No scan has run on
  arm64 yet.
- Docker Compose installation (COMPOSE-01 part K5c, RUNNER-01 part 2.5): `scripts/compose_acceptance.py
  --with-run-scan` proves a real Run scan in the installation. It starts a stand-in git host as test equipment
  (`scripts/compose_acceptance_git_stand_in.py`: https with its own CA, one generated repository, a made-up token),
  adds the connection and the repository address through the interface, queues a Semgrep, a Gitleaks and a Trivy
  scan, and checks the findings, the runner log and that no secret value leaks. The guide page describes the scan
  runner, a new section "Run a scan", and the measured memory, disk and downloads; it now says that a backup dump
  holds connection tokens in clear text.
- Scan runner: a runner in `cache` mode can be told which scanners' data to keep (`data_scanners`,
  `SCAN_RUNNER_DATA_SCANNERS`). It then downloads, refreshes and announces only the data of those scanners, in the
  order they are named; data already on disk for another scanner is left untouched and not read. The Docker Compose
  installation's runner keeps only Trivy's two databases (about 3.4 GiB) instead of four (about 8.3 GB). Unset keeps
  the earlier behaviour.
- RUNNER-01 part 4.4a: the Kubernetes runner ran its first scans in a real cluster (single-node k3s on the
  acceptance VM, the Compose installation as the dashboard): Semgrep, Gitleaks and Trivy through Run scan, a cancel,
  a deleted runner pod and a switch back to direct mode. No code changed. The runner Deployment draft now mounts
  the scanner database claim whole and read-only (a `.state` subPath kept the pod from starting on a fresh claim),
  and new drafts cover the scan Jobs' ServiceAccount and the runner pod's egress. Two findings are open before any
  production use: a replaced runner pod deletes the Job its predecessor still runs, and `deletecollection` on
  Secrets returns their data.
- Docker Compose installation (COMPOSE-01 part K6, the `dast` half): `docker compose --profile dast up -d --wait`
  starts a DAST runner (`compose-dast-runner`, tag `dast`, no untagged jobs) inside the pinned ZAP image and adds
  ZAP to the scanners once, when that runner is created (`flask scan-runner create --add-scans ZAP`, with an audit
  row; a later start never changes an administrator's list). The DAST runner has its own token volume and a health
  check `up --wait` accepts (the ZAP image's own check asks a port nothing listens on here). Without the profile
  nothing changes and the ZAP image is not pulled. `scripts/compose_acceptance.py --with-dast` runs a real passive
  ZAP scan against a test target it starts itself (`scripts/compose_acceptance_dast_target.py`). The guide page has
  a section "Scan a web application", with the switch a target on a private address needs.
- Kubernetes runner (RUNNER-01 part 4.4a, findings F1 and F2): a deleted, evicted or drained runner pod no longer
  has its running scan deleted by its replacement. The runner holds a Lease per runner id (`scan-runner-lock-<id>`;
  the Role draft gains get, update and create on leases); a replacement waits until the Lease is released or was
  not renewed for 60 seconds, and only then cleans up and asks for work. A holder that cannot renew for 40 seconds
  asks for no job and creates no Job. A draft admission policy (`04-admission-own-objects.yaml`, Kubernetes 1.30 or
  later) confines the runner's account to the objects of its own attempts, and its Jobs to their own Secrets, so
  it cannot read another Secret of its namespace by deleting or mounting it. Not applied anywhere but the
  acceptance cluster.
- RUNNER-01 part 4.4a: cluster acceptance of DAST (passive, an API scan from a document address, the login Secret)
  and of Trivy Image with a registry login on the Kubernetes runner, under the runner lock and the draft admission
  policies. No rule of the RBAC or admission drafts had to change. An example DAST egress overlay is added to the
  drafts, and the DAST test target of the acceptance script can serve a small API (opt-in). Findings F5 to F10 are
  recorded in the plan; two of them also concern the direct path (the build-sandbox policy draft refuses DAST Jobs;
  Trivy Image fails when the scanner database claim is mounted).
- Fixed (RUNNER-01 F6, F10): Settings › Scans has a `ZAP (DAST)` box, so an administrator switches DAST scanning
  on and off on the page; before, ZAP could only be added by a command or by hand. A save keeps every scanner name
  the page has no box for; it used to write the list from the checked boxes alone and dropped such names, ZAP
  included. The Kubernetes runner's error for a refused call carries the API server's reason, its message (one
  line, at most 400 characters) and the refused field names, so an admission policy's refusal is visible in the
  runner log; a Secret or ConfigMap refusal gives field and reason names only. The dashboard still shows the fixed
  sentence for the attempt.
- Pull runner (RUNNER-01 part 4.4a, F7 and F9): a scan that fails within seconds keeps its log, and a scan pod
  that can never start no longer holds the queue. The dashboard keeps taking the trace and the final state report
  of an attempt whose own report upload failed its job, until that attempt's lease runs out (at most 120 seconds;
  no lease renewal, no change to the job's status, tasks or findings). The Kubernetes runner fails an attempt whose
  pod cannot start (`InvalidImageName` and `ErrImageNeverPull` at once, `CreateContainerConfigError` after
  2 minutes, image pull errors or an unschedulable pod after 10 minutes) with `executor_error` and deletes its
  Job. Contract 2 and the direct path are unchanged.
- Fixed (RUNNER-01 F9): a scan that a Kubernetes runner could not start (a container waiting in
  `CreateContainerConfigError`, an image pull error or an invalid image name) shows a sentence that names the step
  and the reason, in place of "The runner could not start this scan." An image that could not be pulled has its
  own sentence for a runner job, since the direct path's names a setting the runner does not use. Only a fixed set
  of reason words is read; nothing the runner wrote is shown as text.
- RUNNER-01 F9, routing: a scan that reads scanner data from its runner goes only to a runner that announces it
  holds that data. Which scanner reads which data comes from one table shared by the dashboard and the runner; only
  presence counts, never age. A runner that announces nothing is routed as before. A scan that waits for this
  reason says so ("No online scan runner holds the scanner data this scan needs: ..."), and Readiness shows a
  "Scanners on runners" warning for each enabled scanner whose scans no online runner would take. The contract
  number and `direct` mode are unchanged.
- Fixed (RUNNER-01 4.4a F8, both scan paths): a Trivy Image scan failed on every attempt when a scanner database
  volume is set (`mkdir /tmp/trivy-cache/fanal: permission denied`); it now keeps its layer cache in memory
  (`--cache-backend memory`) when the volume is mounted. Repository scans and Jobs without the volume are
  unchanged; no new runner image is needed.
- Build sandbox admission policy draft (K8S-2; RUNNER-01 4.4a F5): the draft refused every DAST Job and every
  Trivy Image Job with a registry CA. It now admits a pod of the DAST shape (one `scanner-zap`, at most one
  `zap-home-seed`, their own image pinned by digest, only their own volumes) and the attempt's `registry-ca` and
  `dast-login` Secrets at their fixed places; a repository scan that carries the DAST label is refused. The
  optional image policy gains a `zapImage` key. Drafts only; nothing is applied outside the acceptance cluster.
- RUNNER-01 part 4.4a: the fixes F6 (admission refusal text in the runner log), F9 (a pod that cannot start fails
  after 120 seconds with its sentence; routing by announced scanner data) and F10 (the ZAP box on Settings › Scans)
  proven on the acceptance cluster. The cluster proof of F7 is still open.
- Fixed (RUNNER-01 F11, both scan paths): a report upload that met another update of the same scan (the runner's
  state report, or the reconcile sweep) could be chosen as a PostgreSQL deadlock's victim and lose the attempt,
  because its receipt stayed "received" and every retry of the uploader was answered 409 for five minutes. The
  callback now locks the scan job's row before it marks the task (the order the other writers use), retries a
  deadlock or serialization failure within the request (three tries), and if it persists answers 503 with its
  receipt released, so the uploader's next retry is taken. No new runner image is needed.
- RUNNER-01 part 4.4a: F7 proven on the acceptance cluster. A scan that fails within seconds keeps its trace and
  the runner's final state report, for a scan login that does not answer, a login refused with 401 (dead letter at
  the upload) and an image that is not in the registry; cancel and a killed runner pod behave as before. F11 was
  watched over 15 jobs with no collision, so its retry path is proven by unit tests only.
- Fixed (both scan paths): a Trivy Image scan of an image the registry does not have (`MANIFEST_UNKNOWN`,
  `NAME_UNKNOWN`) said the vulnerability database or the registry credential was at fault and spent both attempts.
  It now says the image or its tag was not found in the registry and to check the image address in the scan
  definition, and the job ends at once when every task of it failed this way. Wrong passwords, unreachable
  registries, TLS errors and database failures keep their sentences and their retry. Dashboard only; no runner
  image change.
- Scan page (both scan paths): a scan that succeeded, or is running its retry, no longer shows an earlier attempt's
  error as a red failure; it is shown as "Attempt 1 ended: ..." in a neutral band on the scan page and as a muted
  line in the scan list. The stored error is unchanged. A Kubernetes scan runner that gives up on a pod no node
  could schedule records `Unschedulable`, and the dashboard says so with a fixed sentence (the runner part needs a
  runner image rebuild to take effect).
- Fixed (direct scan path, MS-DIRECT-STUCK-01): a scan whose pod could never start (an image that cannot be pulled, a
  missing Secret or volume, no node that can take it) kept its slot until the whole time limit of the job ran out.
  The sweep now ends such an attempt early, with the times the scan runner uses (`InvalidImageName` and
  `ErrImageNeverPull` at once, `CreateContainerConfigError` after 120 s, image pull errors and `Unschedulable` after
  600 s): the Kubernetes Job is deleted, the slot is freed, the person sees the fixed sentence, and the existing retry
  rule decides on a second attempt. Ordinary waits (`ContainerCreating`, `PodInitializing`) never end a scan. No new
  setting, no new cluster permission.

## [0.9.11] - 2026-12-11

- Run scans follow the normal scan stream (RUNSCAN): a repository run re-imports and closes
  what a complete whole-repository run no longer reports, its stream shows a Run scan badge, Trivy repository scans skip
  test directories, and the scan runner image moves to Trivy 0.77.0. GitLab issues are assigned to the project's
  Developer from Access (ISSUE-ASSIGN-01). Three What's new entries. No migration.
- After the deploy (administrator): set `MANUAL_SCAN_AGENT_IMAGE` to the `scan-runner:2026.12.11` image and
  `MANUAL_SCAN_AGENT_IMAGE_DIGEST` to its registry digest (RUNSCAN-01), not
  before: the `--trace-http` protection for Trivy 0.77.0 ships with this release. Optional: a one-off backfill script, dry run first, assigns
  open issues that have no assignee.

- User guide: DAST scans have their own page.

- User guide: a What's new entry for 0.9.10 (Gemini 4 models in AI review), so the release notes list 0.9.10. Six
  pages checked against the dashboard and marked verified for 0.9.10 (API tokens, branding and language, release
  notes, troubleshooting, notifications, product and project pages), with corrections where they had drifted.

- Scans (RUNSCAN-06b): the scan runner image moves from Trivy 0.74.0 to 0.77.0 (checksums file verified with cosign).
  The flags, the Maven warning, the report fields and the database layout the runner relies on were checked against
  the v0.77.0 source. A scan definition can no longer pass `--trace-http` or `--cacert`. The Go module licence tables
  and the runner notices were read again from the 0.77.0 binary. The image is `scan-runner:2026.12.11`;
  customer CI examples still name `aquasec/trivy:0.74.0`.

- Scans (RUNSCAN-02): a Run scan stream now reads like any other stream. Where a page showed the stored title
  `Manual Scan (<scanner>)` (the project page's Scan coverage panel, its import history and Late streams list, and the
  observation history of a finding) it shows the scanner's own name plus a small "Run scan" badge, which replaces the
  old "Manual" chip. The badge links to the scan page and its tooltip says who started the run (the person, the API
  token prefix or a schedule) and which saved definition it ran from; the finding header carries it when the latest
  observation came from Run scan. Display only: the stored stream identity, filters, grouping, exports, the API, the
  scan reports and the stream-management and operations pages keep the stored title. One shared helper
  (`services/run_scan_display.py`) and one macro (`run_scan_badge`). No migration.
- Manual scans (RUNSCAN-01): a repository run scan follows the normal scan stream
  lifecycle. Every scanner's report (Trivy, Semgrep, Gitleaks and the others the runner runs) is re-imported
  (`reimport_scan`) into the existing stream `Manual Scan (<scanner>)` / `manual-scan` (identity unchanged), so it
  matches the earlier runs' findings on any commit, reopens a closed finding it reports again, and closes the findings
  it no longer reports when `repository_closes_old_findings` allows it: job and task cover the whole repository, the
  scanner did not fail (its "findings found" exit codes count as success), the job and task were not cancelled or
  timed out, and the run is not incomplete (Trivy Maven versions unresolved, .NET build incomplete). Otherwise it
  re-imports with `close_old_findings=false` (match, never close). The import's own rules still apply: an incomplete
  report, a late report of an older job (the build id is now `job * 1000 + attempt` for repository jobs too, as for
  DAST, instead of `mscan-<job>-<task>-<attempt>`) and Trivy's declared scope (`TRIVY_SCANNERS = 'vuln'`, shared by the
  argument list and `declared_scan_scope`) keep findings open, so a vulnerability run never closes a licence, secret or
  misconfiguration finding. The trigger (Run scan form, `POST /api/v2|v3/scans/`, schedule, definition) plays no part.
  The receipt's and the scan page's closed tally now count real closes. A run scan still never retires a STREAM-11
  cutover stream. New msgids (Turkish pending the catalogue run): the Run scan form branch warning, the run form hint
  (key `scan-closes-nothing` renamed `scan-closes-like-ci`, so a person who dismissed the old one sees the new rule;
  `userdocs/inventory.json` follows) and the scan comparison report's "Not seen, not closed" explanation (HTML and
  Word). Agent file Path C and platform notes (golden files follow), user docs (Manual scans, Concepts,
  Troubleshooting; EN, TR), `docs/import-api-v3` (EN, TR), `docs/scan-reports.md` and the manual scan agent notes
  updated. No migration.
- Scans (RUNSCAN-07): filesystem Trivy repository scans (`k8s_scan_job_service._trivy_argv`) now skip test directories
  by default via `TRIVY_DEFAULT_SKIP_DIRS` (`**/tests`, `**/test`, `**/*.Tests`), passed as repeated `--skip-dirs`
  arguments right after `--skip-dirs /workspace/.reports`; container image scans (`_trivy_image_argv`) and other
  scanners are unchanged. `--skip-dirs` is now allowed in a Trivy scan definition's `extra_args`
  (`scan_definition_service.EXTRA_ARG_ALLOWLIST['Trivy']`, `ArgSpec('glob')` with the same path/glob validation as
  `--skip-files`; kept protected on `Trivy Image`): when a definition passes its own `--skip-dirs` in `extra_args`,
  those replace `TRIVY_DEFAULT_SKIP_DIRS`, while `/workspace/.reports` always stays skipped. Updated the golden Job
  manifests (`tests/fixtures/manual_scan_07_golden_manifests.json`) and EN/TR user docs (`scan-definitions.md`,
  `manual-scans.md`). No migration.
- Manual scans (RUNSCAN-03): removed the SEC-09-F1 close-candidates list end to end — `services/manual_scan_close_candidates.py`,
  the `POST /scans/<id>/close-candidates` and `POST /manual-scans/<id>/close-candidates` routes
  (`manual_scans.close_candidates_post`), the `close_candidates` / `can_close_candidates` job-detail context, the
  *Findings this scan did not report* section in `templates/manual_scans/detail.html`, `initCloseCandidates` and the
  `candidates` live-section hook in `static/js/secops.js` and `static/js/scan_detail.js`, and the `close_candidates.*`
  JS catalogue keys in `services/locale_service.py`. With RUNSCAN-01, successful whole-repository repository runs close
  unreported findings automatically like any scan stream; updated the EN/TR user guide (`following-scans.md`,
  `manual-scans.md`) and `userdocs/inventory.json` accordingly. No migration.
- Manual scans (RUNSCAN-05): the scan detail page (`/scans/<id>`) and the Run scan forms (`/scans/run`,
  `/scans/dast/run`, once a project is chosen) now warn when the project resolves to no scan e-mail recipients
  ("This project has no notification recipients; new findings from this scan are not emailed."). Viewers who may edit
  the project's Notification Settings (`maintainer`, `owner`, `admin`, `sec_admin`) get a link to that page; others
  see the warning text without a link. Resolved once per render by `NotificationService.has_recipients`, sharing
  `_iter_recipients` with `_resolve_recipients` (and collapsing `get_all_grantees_for_project` and `_is_notified` to
  single queries to stay within the Run scan SQL budget). No migration.

- Manual scans (RUNSCAN-04): a job's Started time and each task's start now come from the pod's container timeline (the
  earliest container start for the job, the task's own scanner container for the task) instead of the moment the sweep
  or the callback first saw it, so a scan shorter than the reconcile window no longer shows its callback instant as both
  start and finish and no longer leaves the task's start empty. A start is only ever moved earlier; without a timeline
  nothing changes. Applied wherever the timeline is recorded (the reconcile sweep and the terminal log capture, which
  covers a job that finished before the sweep saw it). No migration.
- Scans (RUNSCAN-06a): every Trivy container (filesystem and image) runs with `--skip-version-check` and
  `--disable-telemetry`, and every Syft container with `SYFT_CHECK_FOR_APP_UPDATE=false`, whether or not the intel feed
  is on; before, only feed-mode runs did, so other runs contacted `check.trivy.dev` and ended with a "new Trivy version"
  notice. `--offline-scan` stays feed mode only (and with the offline volume). Constants renamed:
  `TRIVY_FEED_MODE_FLAGS` is now `TRIVY_ALWAYS_FLAGS` plus `TRIVY_FEED_ONLY_FLAGS`, `SYFT_FEED_MODE_ENV` is `SYFT_ENV`.
  The golden Job manifests of the feed-off cases gain those arguments (and Syft's variable). No migration.
- Issues (ISSUE-ASSIGN-01): a tracker issue opened for a Project is assigned to the Project's Developer from Access
  (the person the finding page shows; the legacy `technical_contact` only when Access has none), and a GitLab issue
  gets one comment that mentions the Owner and the other developers and maintainers (the issue is confidential). Group
  issues get the same. "First" is now the earliest grant in `get_all_grantees_for_project`, `get_all_grantees_bulk` and
  `get_primary_owner_name` (their queries had no ORDER BY), so the page and the assignee name the same person. The GitLab
  e-mail lookup matches the address exactly instead of taking the first search hit and is cached for 5 minutes;
  `GitLabService.update_issue_assignees` is new. The finding dict no longer has `technical_contact_email`. User docs:
  GitLab integration page (EN, TR) and Project management. A one-off backfill script
  assigns and mentions on open issues that have no assignee. No migration.

## [0.9.10] - 2026-12-07

- AI review can use the Gemini 4 models (GEMINI4-01); the FP / risk acceptance decision model moves to
  `gemini-4-hydrogen` by a setting change an administrator makes after the deploy. No migration.
- Deploy (the RBAC manifest for the scan runner): the scheduler service account is in the scan-dispatch
  RoleBinding.
- User guide: 12 pages are past the AGE-01 age limit (10 verified at 0.9.0, 2 at 0.9.1). This release changes none of
  them and adds no What's new entry: the only runtime change is the Gemini 4 request config, which needs no new UI.

- AI review (GEMINI4-01): Gemini 4 models (`gemini-4-*`) work in the AI review and in Test Connection. They cannot turn
  thinking off, so the request sets `thinkingLevel` low (never `thinkingBudget`) and `maxOutputTokens` at least 8000;
  Test Connection now builds the same `generationConfig` as the review call, and both read the reply from the
  non-thought parts instead of the first part. Gemini 2.5 / 3 Flash and Pro requests are unchanged.

- Tooling (I18N-13): the Turkish rewrite of the catalogue and the user guide runs on the
  Message Batches API with Claude Fable 5.2. It builds the requests and index files per plan batch (K01 alone, then
  catalogue P1, P2, P3 and the guide), parses the results into proposals and a review CSV while refusing any that
  break a plan invariant (placeholders, HTML tags, plural count, test locks, the bold-label rule), and applies one
  batch at a time through `scripts/i18n.sh compile`, idempotent and refusing a catalogue whose msgid set changed.
  `scripts/i18n_msgstr_check.py` is added as the plan specifies.
- Tooling (offline enrichment): `--model fable` sends requests to Claude Fable 5.2
  (`claude-fable-5-2`, $8 / $40 per million tokens, batch half). The request body is the same as for Opus 5.5; the
  effort is set explicitly because Fable defaults to high. One probe request answered with valid JSON (2026-11-21).
- Tooling (offline enrichment): three request-set builders for the remaining API
  credit, submitted with the existing `submit --requests`: `adv13_check` (does an ADV-13 auto-dismissed advisory concern
  the installed package's code; quote-checked review sheet, the findings' file paths only with `--with-file-path`),
  `code_review` (our tracked `routes/services/utils/models` code against the security rules; a file the secret
  redaction would change is sent redacted when its line count holds, else the touched part is skipped; claims kept only
  when the quote is at the claimed line) and `nofix_worksheet` (No-Fix "newer release" rows
  joined to the validated fixed-version answers, plus the pairs still to ask).

## [0.9.9] - 2026-11-21

- Secret-scanner findings are never sent to an AI model, and new imports store finding text with credentials masked
  (SECRETS-01 D5, D6). Rows stored before 0.9.9 show `seen_updated` once on their next reimport (and run the No-Fix
  revalidation once) until an administrator runs the one-off redaction script, which rewrites them.
- Finding search matches the file path again; lists keep their place after an action; an Inventory Watch finding
  stays open while its new version is still affected (DC-TITLE-01-F1, KEEP-FILTERS-01, INV-11-F1).
- User guide: all 25 pages that were more than eight versions old are re-verified against 0.9.8 (DOCS-AGE-0980).

- Inventory Watch (lifecycle, `inventory_match_service.lifecycle_decision`): a finding no longer closes as mitigated
  (`package_gone`) when its version leaves the component lists for another version that the advisory still affects (or
  that cannot be compared) and that nothing else tracks (no finding with that version's uid in the environment, no open
  or person-decided scanner finding of the CVE on it). The finding stays open and an `inventory_match_version_moved`
  event names the versions, once per set. With `INVENTORY_MATCH_FINDINGS_ENABLED` off nothing opens the new version, so
  the old closure dropped the risk; a move to a fixed version still closes as before. Found while checking recent
  closures: all 7 were moves to the fixed version, so none was wrong (INV-11-F1).
- Manual scans (run form, user guide EN + TR): the branch warning no longer says each new scan closes the other branch's
  findings. A manual scan of a repository imports with `close_old_findings` false and never as a re-import, so it closes
  nothing; the warning now says both branches' findings mix in the Environment and the other branch's findings stay open.
  Text only, no behaviour change (DOCS-AGE-0980-F1).
- Tooling (offline enrichment): the prompt and `validate` refuse the two error classes
  people found. A `fixed_version_derived` answer quoted from a machine-built range (OSV `extracted_events`, an NVD CPE
  match) is dropped as `fix_from_record_range`. An `alias` answer whose quote offers the other package as the fix or a
  replacement is dropped as `alias_is_the_fix`, and one whose quote is only links as `quote_only_links`; the prompt says
  a fork or replacement that carries the fix is not an alias (FEED-ENRICH-01-F2).
- Tooling (offline enrichment): `validate` judges a set only by the answers of the
  batches submitted from that set's own requests file (found in `run.json` by SHA-256, plus its requeues), recorded as
  `provenance.answer_scope`; when no batch matches and a candidate was answered in two batches it refuses until
  `--batch-id` names them. A candidate asked again keeps its `custom_id`, so the 2026-10-29 batch 7 had been judged on
  its 2026-10-14 answers (FEED-ENRICH-01-F2).
- Tooling (offline enrichment): the API client sends `anthropic-workspace-id` when `~/.config/secops-enrich/workspace`
  (or `SECOPS_ENRICH_WORKSPACE_FILE`) holds a workspace id, which a key not scoped to a workspace requires
  (FEED-ENRICH-01-F2).
- Tooling (offline enrichment): `review draw --full` puts every validated row on the review sheet and `review apply`
  then writes only the rows a person approved (`reviewed.method: "full"`, no error-rate drop); a forced full redraw
  keeps prescreen and decisions by `custom_id`. The sample review is unchanged (from the unmerged `enrich-full-review`
  branch, FEED-ENRICH-01-F2).
- Expired compatibility names removed (ALIAS-CLEANUP-01): the metrics pages no longer read the old `type=` Product name
  (use `product_type_id`; the old tab redirects drop it too), CI upload health no longer reads `project=` and Relocated
  risk no longer reads `project_id=` (use `product_id`); a saved link that still carries an old name now shows the
  unfiltered page instead of the filtered one, and the two names can no longer clash into a 400. `utils/legacy_project_arg.py`
  is gone. The Weekly brief no longer shows a `manager` the **Open Triage Queue** button, because that role has no queue.
  Tests changed or added, written, not run.
- User guide (DOCS-AGE-0980-F1, EN and TR): the CI upload health section of Getting scans in is its own page, CI upload
  health (Getting scans in is back under the length limit); Sign in and first look names the `manager` role among the
  Projects landing roles; Manual scans says a platform DAST run of a saved target closes what it no longer sees; Issues
  and tracker sync re-verified against 0.9.8 (managers see every project's issues, the Product filter of the report,
  group-issue findings skipped by bulk creation, the GitLab signature rule).
- Security: AI review no longer runs on a secret scanner's finding (Gitleaks, Trufflehog, GitLab Secret Detection, any
  scanner in the `secret` category, and Trivy's or KICS's secret results by their class tag). Its file holds the
  credential, so nothing is fetched, built or sent: auto-triage gives it the existing "Not applicable" AI state with its
  own reason (no job), and a person's false positive, a risk acceptance, the retry button and a bulk false positive no
  longer queue a review for it; a review queued before the release ends "Not applicable" without a call. A
  classification lookup that fails counts as a secret finding (nothing is sent). Earlier AI verdicts on such findings
  are kept (SECRETS-01 D5).
- Security: the redaction in front of every AI prompt also masks names that were not on its list (`"Key": "..."`, `Pwd=`,
  `passphrase`; a key-like name such as `SMTP_PASS` or `sendGridKey` when its value looks like a credential, never
  `monkey` or `bypass`), the password or account key of a `Key=Value;` connection string, incoming webhook addresses
  (Slack, Teams, Discord, Logic Apps, Google Chat), a credential in an address query (`sig=`, `token=`, presigned
  `X-Amz-Signature` / `X-Goog-Signature`; `code=` only on an Azure Functions host), any `Authorization:` scheme and a
  `Basic` value holding `+`, `/` or `=`, `Cookie:`, `curl -u user:password`, `mysql -p<password>`, more provider
  shapes (GitLab runner and deploy tokens, Stripe, SendGrid, npm, AWS temporary keys, Slack app tokens) and key
  material without its header (a go.sum `h1:` digest is left alone). A masked value keeps its own quoting, an unquoted
  value stops before an HTML tag, and a key cut before its END line is masked to the end of its body (stopping at a
  short line or a closing quote), not to the end of the text; the key patterns read long input in linear time
  (SECRETS-01 D5).
- Security: an import stores a scanner's description, mitigation and steps to reproduce through the same redaction
  (a SAST description's escaped snippet is read as the source it shows), so the finding page, the scan report (PDF,
  HTML, Word, CSV), the issue body and the API no longer show a private key body, a token or a `user:password@`
  address from a Fortify, Semgrep, SARIF, Dependency-Check or Trivy text. Identity is unchanged: the uid, the hash and
  the title come from the parsed finding, which is never redacted, and the evidence fingerprint compares redacted
  with redacted, so an unchanged reimport stays `seen_unchanged`. Only the parsers that mask the value themselves
  (Gitleaks, Trufflehog, GitLab Secret Detection) keep their own text. Rows stored before the release are rewritten by
  `services/finding_text_redaction_service.py` through a one-off, administrator-run redaction script (dry run,
  expected count, compare-and-set, one `finding_text_redacted` audit row per finding, SIEM id 2004, in the audit
  evidence pack); a second, read-only script counts token-shaped strings in stored AI review text
  (SECRETS-01 D6). Tests written, not run.
- Project list, Risk Acceptances and False Positives: after edit, delete, approve, reject, expire or removing a finding the
  person goes back to the page they were on, with the search text and Product filter they had, instead of the bare list
  (creating a Project still returns to the bare list, so the new Project is visible); a Referer from another site still
  falls back to the list, and a `type_id` that is not a positive whole number no longer reaches the Project list query
  (KEEP-FILTERS-01).
- Finding search (Findings page, Project page and `/api/v2/findings/`) also matches the file path, so a scanned file
  name such as `swagger-ui-5.10.3.jar` finds its Dependency-Check or SAST finding again (DC-TITLE-01-F1).
- User guide: Settings reference, Manage users and authentication and Instructions for your coding agent (EN and TR)
  re-verified against 0.9.8: self-service API tokens, the manager role on the settings pages, the profile link on the user
  table and the tokens of a deactivated account are described (DOCS-AGE-0980, part 1).
- Tests made date-independent (INV-07-F1; tests only, no behaviour change): the component list of a scan stream older than
  30 days is stale (INV-07), and `tests/test_inv_02_sbom_export.py`, `tests/test_inv_02_f1_cyclonedx_schema.py` and
  `tests/test_inv_05_stream_bom.py` used fixed October 2026 scan dates, so they fail once those dates are more than 30 days old. Their
  scan dates are now relative to today (current lists stay current, the older list of a stream stays older). Written, not run.
- User guide: eleven pages (EN and TR) re-verified against 0.9.8: Security metrics and grading, AI review, Finding page,
  Priority score, Review queue, Findings workbench, Automatic risk rules, CWE pages, Internal advisories, Security
  standards and CVE pages, Advisory and CPE checks. Changed: the included-AI-service limit notice and the Not
  applicable state, the stream last-scan band, the derived-finding card and the DAST request and response on the finding
  page, the Inventory Watch review case, the closed side of the CVE page and the Closed columns of the internal advisory
  pages, Create issue rule on the CVE and CWE pages, the manager role on Operations metrics and the findings
  workbench, and what the workbench search matches (DOCS-AGE-0980, part 2).
- User guide: the last eleven pages AGE-01 listed (Welcome, Supported versions, GitHub and GitLab connections,
  Integrations overview, Hierarchy and concepts, Project management, Following a scan, Getting scans in, Home pages,
  Roles and access; EN and TR) re-verified against 0.9.8, so no page is past the age limit. Changed: the manager role on
  the Weekly brief and as a Projects landing page, self-service tokens in the CI wizard and for a deactivated account,
  the Project list search and Product filter and the Product move rule, DAST scan pages, the Product picker of the CI
  wizard; Issues and tracker sync now describes the four issue target layers (DOCS-AGE-0980, part 3).

## [0.9.8] - 2026-11-19

- Issue rules now open issues for Inventory Watch findings (the only record of a risk no scanner reports yet);
  relocated-risk findings still go to their scanner finding (ISSUE-RULES-06).
- Issue rules show one status chip per decision and how many issues are fixed and still open (ISSUE-RULES-05).
- One JDK installation under every scanner's name: IBM Semeru enters the component inventory, and a Trivy rpm/deb or
  Grype JVM finding of the same JDK confirms and closes the Inventory Watch finding instead of standing beside it
  (INV-09).
- Internal advisory pages total opened, open and closed findings and say why each closed; staff see matches not
  opened while Inventory Watch's switch is off (INV-10).
- User guide: 44 pages still carry `verified: 0.8.27` (AGE-01); they were not re-checked against the dashboard at this
  cut and are re-verified separately.

- INV-09: one JDK installation under every scanner's name. Syft's IBM Semeru component (`pkg:generic/ibm/java_sdk`) now
  gives a `jdk` / `semeru` inventory row (`runtime_components` reads the `java_sdk` product), so images built on Semeru
  reach the Components page and Inventory Watch. A scanner finding of the same installation now holds a `jdk` target at
  creation (`scanner_reports`) and verifies the derived finding in the lifecycle (`scanner_verified`): a Trivy OS package
  (`java-25-amazon-corretto-headless`, `openjdk-21-jre`) whose name and version resolve to the target's vendor and JEP 223
  version, and a Grype binary JVM finding (`openjdk` / `java_sdk` / `jdk` / `jre`, `21.0.12.1+1-LTS`, no ecosystem) with
  the target's version, whose vendor is its `purl-namespace:` tag (`ibm` = Semeru, `azul` = Zulu) or else the single
  vendor the environment holds at that version (two vendors: no match). Only a `jdk` target is read this way; every
  other target is matched as before. A Grype JVM finding with no namespace tag now names its vendor from its install
  path (`/usr/lib/jvm/java-21-amazon-corretto/release`, read with `runtime_components.vendor_from_hint`, the words
  `jdk_entry_from_jvm` uses) before the single-vendor rule; `/opt/java/openjdk/release` names none and falls through.
- INV-10: an internal advisory's page has a summary strip (Opened, Open, Closed) and says why the closed findings
  closed (version changed or package gone, taken over by the scanner, advisory withdrawn or narrowed, not confirmed by
  the scanner, or a person's decision by kind), read from each finding's latest lifecycle event in one window query
  within the viewer's project scope; the environment table adds Closed and Last change, and the list adds a Closed
  column. Staff also get a band "The switch is off: N matches were not opened" with a link to the preview, loaded after
  the page is drawn from `GET /advisories/internal/<id>/pending.json` (403 for anyone else), so the page never runs the
  matcher. A finding an administrator withdrew (or a RETRO undo took back, `inventory_match_withdrawn`) stays in the
  page's and the list's counts, as Opened and Closed, with its own reason "Taken back by an administrator". No migration.
- ISSUE-RULES-06: issue rules now see Inventory Watch findings (`inventory_match`), which have no scanner finding behind
  them; findings derived by relocation (`advisory_relocation`, `advisory_absent_package`) stay with their scanner
  finding. While the issue of an Inventory Watch finding that a scanner has confirmed is still open, no second issue is
  opened for the scanner finding (new reason `inventory_issue`, with its sentence on the rule page and the finding
  card); once the sync has closed that issue, a rule may open a fresh one for the scanner finding.
- ISSUE-RULES-05: on an issue rule's page a decision row shows one status chip (the finding's state once it is closed,
  else the decision), and a live rule's header reads Last run, Opened, Fixed, Still open and Failed; a rule in dry run keeps its header.
- TERM-01: "hidden" is no longer used for security data: the scan report appendix reads "Categories Excluded by the
  Scan Policy", the parser builder says redacted, and the posture, flow and discovery texts say not shown or filtered out.

## [0.9.7] - 2026-11-18

- Dependency-Check findings are titled with the library and its version instead of the scanned file's name, and
  stored titles are rewritten the same way (DC-TITLE-01, migration 273).
- Security upgrades of 7 Python dependencies, stricter response headers (CSP, COOP, CORP) and a Gitleaks
  configuration.

- **Security: Upgraded 7 Python dependencies in `pyproject.toml` and `poetry.lock` to remediate 76 Trivy CVE findings.**
  - `pillow`: upgraded from 12.3.0 to 13.0.0 (remediating 41 CVEs including CVE-2026-112900, CVE-2026-112393, CVE-2026-112403, CVE-2026-112398, CVE-2026-96639).
  - `pypdf`: upgraded from 6.18.1 to 7.0.1 (remediating 20 CVEs including CVE-2026-103000, CVE-2026-102998, CVE-2026-102999, CVE-2026-119203, CVE-2026-119209).
  - `authlib`: upgraded from 1.7.2 to 1.9.5 (remediating 8 CVEs including CVE-2026-96760, CVE-2026-114615, CVE-2026-114616, CVE-2026-116672).
  - `urllib3`: upgraded from 2.7.0 to 2.8.0 (remediating 3 CVEs: CVE-2026-97689, CVE-2026-97687, CVE-2026-97688).
  - `joserfc`: upgraded from 1.7.4 to 1.8.0 (remediating 2 CVEs: CVE-2026-119283, CVE-2026-119284).
  - `certifi`: upgraded from 2025.11.12 to 2026.10.23 (remediating GHSA-6q48-6c7w-9gw2).
  - `werkzeug`: upgraded from 3.1.6 to 3.1.9 (remediating CVE-2026-102598).
- **Security: Added strict HTTP security headers in `app.py` after-request hook.**
  - Added `Content-Security-Policy` with `default-src 'self'` policy.
  - Added `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin` site isolation headers mitigating Spectre vulnerabilities flagged by DAST ZAP.
- **Security: Added `.gitleaks.toml` configuration (PROD-04-C).**
  - Configured allowlists for review evidence, test fixtures, third-party distribution checksums, and placeholders.
- **Fixed: Dependency-Check finding titles name the component, not the scanned file (DC-TITLE-01).**
  - The parser titled every finding `<file name> - <vulnerability>`, so a library found inside a build output read
    `main-be90e00a3c0a73d4.js - CVE-2025-29927` instead of naming nextjs 12.0.1. Both the JSON and the XML branch now
    write `<component> <version> - <vulnerability>` (`<component> - <vulnerability>` without a version) through one
    helper, `dependency_check_title`; a dependency nothing identified keeps its file name, as before. The file stays in
    `file_path`. No identity moves: uid, `hash_code`, hash inputs, component, version and tags are unchanged, and the
    parser identity lock moved only the row digests of the Dependency-Check fixtures (their titles).
  - Migration `273_dependency_check_titles` rewrites stored Dependency-Check titles, open and closed, only where the
    stored title is provably the old generated one (it ends with ` - ` plus the vulnerability name kept in the uid)
    and the component name is set; it changes nothing but `title`, and a second run changes 0 rows. A reimport would
    never have rewritten them. Tracker issues already created keep their title.

## [0.9.6] - 2026-11-04

- CVE and advisory pages show closed findings with their lifecycle state, the last closure date and the Projects.
- Issue rule decisions show each finding's current state and whether its issue is closed on the tracker.
- Derived findings close only on evidence of removal or a replacement version; migrations 271 and 272.
- Derived language packages show the right package class; scan readiness reads the database age at the scan.

- CVP-13: the CVE and advisory page's "In our environment" card shows closed findings, their lifecycle state breakdown,
  the last closure date and a scoped closed-project list.
- ISSUE-RULES-04: the Decisions list on an issue rule's page shows each finding's current lifecycle state
  (Fixed, False positive, Risk accepted, Duplicate, Out of scope) and indicates when the linked issue is closed on the tracker.
- DERIVED-EVIDENCE-01: relocation findings require evidence of removal or a replacement version to close;
  scanner silence preserves risk. Fresh inventories can reopen automatic mitigations and scanner duplicate
  handoffs on the same row. Withdrawing Inventory Watch reassesses dependent content-check closures.
  Plain same-group Maven version assumptions are marked unverified on the card; migration 272 tags existing rows.

- DERIVED-CLASS-01: derived language-package findings show the package class; Inventory Watch OS packages and
  manual classifications stay unchanged. Migration 271 corrects cached OS classes for derived language packages.
- READINESS-DB-01: scan readiness shows the last scan date and the database age at that scan. An old scan with a
  fresh database no longer warns merely because time has passed; the existing seven-day database threshold stays.

## [0.9.5] - 2026-10-31

- Derived findings explain themselves: a Why this finding exists card, translated kind badges, no English suffix in
  titles, and withdrawal from the finding page or for selected rows on Relocated risk.
- Inventory Watch can use CNA affected data through approved package mappings (off until Inventory Watch findings
  are enabled); migrations 269 and 270.
- Environment PDFs list up to 20,000 findings (Appendix D); the Integrations connections table fits narrow screens.
- The application image runs as the non-root user 10001.
- Audit: configuration and Project decisions commit with their audit rows, and audit log rows link to their targets.

- User docs: 27 pages re-verified against 0.9.4 (EN and TR); the Turkish SIEM location, scan report file retention and onboarding step state now match the English pages and the code.
- DERIVED-CARD-01: derived findings have translated kind badges and a Why this finding exists card with provenance,
  source links, version evidence and lifecycle rules. Withdrawal now lives in that card. New titles omit English
  derivation suffixes; migration 270 removes only those suffixes from existing derived titles without changing UIDs
  or tracker issues. The English and Turkish lifecycle guide explains the new controls.

- DERIVED-WITHDRAW-01: admins can withdraw a derived finding from its own page, filter Relocated risk by finding
  number, and withdraw selected table rows with individual audits. Withdraw all remains a smaller secondary action
  with an installation-wide count and an explicit every-Project confirmation; Inventory Watch stays excluded from it.

- CNA-PKG-01: NVD API CNA ingestion and resumable weekly discovery for approved installed package mappings;
  Inventory Watch can open CNA-only signals with ecosystem version ordering and complete discrete lists.
  Their findings close and reopen from current inventory evidence only; scanner silence, withdrawn CNA records and
  missing mappings never change their state. Feed-backed targets retain the ordinary lifecycle; no fixes are inferred
  and no advisory rows are written. Installed mappings are computed once per sync. Existing switches stay off by default.
  Migration 269 adds the nullable discovery cursor; no data backfill.

- Run scan page target card uses a two-row layout with matching control heights and labels, and selecting an Environment reloads to enable Run now.
- INTG-CONN-TABLE-01: connection status sits beside the name, narrow cards stack details and visible actions, and Legacy settings keeps Clear accessible on phones.
- RPT-02-F2: environment PDFs above 2,500 findings use a ReportLab Appendix D, up to 20,000 rows; small PDFs, Word and comparison limits stay unchanged.
- SEC-05: the application image runs as UID/GID 10001 with root-owned application files and temporary runtime caches under /tmp; cluster security settings are configured outside the image.

- AUDIT-COMMIT-01: configuration and Project decisions from the audit review now commit with their audit rows; settings writes are staged and audit failures roll back the changes.
- API v2 Project and Environment listings use the native Project links and preserve token Project scope, including Projects without legacy engagements.
- DAST-20-E-F3: a failed, empty ZAP report receipt no longer claims that an API scan sent reads or writes.

- Risk Acceptance finding removal passes the caller's commit policy to actor resolution so the removal and its audit row stay in the caller's transaction.
- Coded parser request trimming stops when no fewer structure lines can be retained, including requests still oversized at two lines.
- Migration 072 backfills imports to `legacy` only when it adds the status column, preserving current `ok` imports on a re-run.
- Migration 034 approves pre-workflow acceptances only when it adds the status column, preserving pending requests on a re-run.

- Inventory Watch preview samples show the severity the finding would receive, including Medium with an unrated note when no rating exists; missing sample severities show an em dash (SBOM-01-F3).

- CVE and CWE pages let administrators and security administrators start a dry-run issue rule with the identifier filled in, and show up to five rules naming it (ISSUE-RULES-03).
- Audit log links (AUDIT-11): one registry (`services/audit_links.py`) turns a row's target into a link to its page
  in the list and in the detail window, older rows included (`product` is a Project, except the two writers that
  record a portfolio; types without a page of their own, or with composite ids, stay text). The full detail is escaped
  and then links its `finding #N`, `Project #N`, `portfolio #N`, `Risk Acceptance #N`, `manual scan #N`, issue
  `rule #N`, CVE, GHSA and CWE ids and its http(s) addresses (through `safe_href`, new tab, `noopener noreferrer`).
  Stored rows, the CSV export and the SIEM line are unchanged. New issue creations (single, bulk, rule, group, adopted
  and orphaned) name the finding or group, its severity, Project and environment, the rule by number and name, and
  the issue's address (`services/issue_audit_detail.py`, bounded lengths; no query per finding, one for a group's
  Project name).
- Standard selector follow-ups (SELECTOR-STD-01 items 5 and 6): `scan_report_schedule_start` validates the requested
  `project_id` via `require_offered` (aborting with 403 when outside the offered set or 404 when non-existent);
  `stage_registry_bindings` enforces `require_offered` for bound container image registry profiles.

## [0.9.4] - 2026-10-26

- DAST scans that sign in first (DAST-20-D): a Product's owner, an admin or a security admin adds a scan login (a
  scan client or a scan user from the identity provider, tied to one listed host) on the Hosts tab; a DAST scan
  definition chooses it, and the scan page says whether the scan was authenticated. The secret is never shown again
  and reaches only ZAP's container for one attempt; a login the identity provider refuses is not retried (migration
  267).
- API scans from an OpenAPI document (DAST-20-E): a definition takes its requests from a document address on the
  target or a file in the Project's repository at a branch or tag. The document is checked before ZAP starts; a scan
  sends only GET, HEAD and OPTIONS operations unless writes are allowed with the host's active-scan permission and a
  confirmation; a refused document is not retried, except an address that did not answer; the scanned document is
  kept as a routing source (migration 268). Accepted on a test cluster; the defects found there are fixed. Needs a
  rebuilt runner image and a ConfigMap permission in the scan namespace.
- DAST by host on the Product page, and DAST in the weekly report (DAST-16).
- Nessus and OpenVAS findings are routed by host-wide DAST routing rules (DAST-18).
- Default issue targets for a Product or the whole installation (ISSUE-AUTOBIND-01 part C, migration 260), and an
  approved list of the targets project owners may choose (part D, migration 261).
- The security scorecard is a tab of the Profile; old Developer profile links open it.
- The remaining hand-written Project and Environment pickers use the shared selector (SELECTOR-STD-01 follow-ups).
- A scan job that reaches dead letter after its retries shows the failed tasks' reasons.
- Inventory Watch no longer opens a finding for a package that only Dependency-Check's lock or requirements list holds
  when the same environment has a current installed-package list from another scanner that covers the ecosystem and
  does not hold the package in any version (SBOM-01-F4): the preview counts it as "Not installed (lock file only)".
  Environments where Dependency-Check is the only scanner are unchanged, and findings already open are not closed.

- Scan dispatch RBAC: the dispatcher may create, update and delete ConfigMaps in the scan namespace (DAST-20-E-F1). An API scan of a repository document mounts its document from a per-attempt ConfigMap;
  the RBAC manifest (applied with kubectl) and the generic
  scan runner manifest now carry the rule; apply it to the cluster after the 0.9.4 deploy.
- DAST API scans: a refused document address, the job's reasons and the reads-only line (DAST-20-E-F2, no migration).
  A 401, 403 or redirect (3xx) on the OpenAPI document address now has its own fixed sentence (`ADDRESS_REFUSED`, runner
  key `refused`; Turkish added) and is not retried: the same request fails the same way, and with a login a second
  attempt costs a second grant. A timeout, a connection error and a 5xx stay "did not answer" and keep their one retry.
  A redirect is still never followed and the token still goes only to the target's origin; nothing new is logged.
  When a job reaches dead letter after its retry budget its own `error` was empty while the reasons sat on the stage;
  `dead_letter_exhausted` now stores the failed tasks' reasons on the job (all scanners; an error the job already has
  stays). The scan page's line about what was sent (only the read operations, or every operation when writes are
  allowed) shows only when ZAP actually ran (exit 0, 1 or 2, or a report arrived), not for a refused document that sent
  nothing. The runner image must be rebuilt for the first
  item.
- User guide: API scans from an OpenAPI document (DAST-20-E, docs only, train 0.9.4), English and Turkish. A new page,
  `scans/dast-api-scans` (in the nav after Scan definitions): the two document sources (an address on the target, a file in
  the Project's repository at a ref) and the form fields, what is checked in the document, that a scan that does not
  allow writes sends only GET, HEAD and OPTIONS and what allowing writes needs (the host's active permission and the
  confirmation), the scan login's token on the document address, the run page, the **API document** step and which
  refusals are not retried (and the address that did not answer, which is), and the scanned document kept as a routing
  source. The existing pages point to it: `scans/scan-definitions` (the **API document** field and a short
  `#dast-api` section), `scans/manual-scans` (a pointer, and an API definition cannot be overridden to another host) and
  `scans/dast-from-ci` (an API definition's refusal at enqueue is HTTP 422). A separate page because the lint's 2,500
  word limit (LEN-01, an error under `--warnings-as-errors`) would fail with the text in `scan-definitions`.
  The manual scan agent notes' user-guide bullet no longer says part E is undocumented. `userdocs/inventory.json` is
  regenerated separately.
- DAST routing for host-only scanners (DAST-18, no migration, train 0.9.4). Nessus (`Tenable Scan`) and OpenVAS
  report a host and a port, not a URL path, and `is_routed_scanner` used to leave them out. They are now routed by host
  rules alone: `dast_route_service.decide(..., host_only=True)` reads the host from the finding's `dast_evidence.uri`
  (else `file_path`; `host`, `host:port/tcp`, an IPv6 address; `host_only_location` normalises it like a rule's host,
  the port dropped) and `match_host` takes only an enabled rule with `path_prefix ''` on that host. A rule with a path
  never takes such a finding, and the port is not part of the match. URL scanners go through the same code as before
  (`match_key`, `finding_url`, `url_parts` untouched). Import and the v3 preflight pass `host_only` to `plan_routing`
  and ignore `visited_urls` for these scanners; the Unrouted tab shows one **Whole host** row per host (its Findings
  link is `dast_prefix=<host>/*`, **Create rule** opens the form with an empty path), the Closed column counts their
  closed findings, the move preview and the scan-move preview take them by the same host rule, and the suggestions
  (DAST-04) leave them out. No statement is added (the move planner reads the scanners it already loaded). Turkish
  through `scripts/i18n.sh` (4 msgids); What's new 0.9.4; the DAST routing page (EN and TR) says it.
- DAST API scans, two defects found by the cluster acceptance on `mscan` (DAST-20-E-F1, no migration). (1) Every API
  scan from a repository document failed with exit 79 "The API document file is missing from the scan container":
  run-scanner refused any symlink, and a Kubernetes ConfigMap volume presents every key as one
  (`openapi.yaml -> ..data/openapi.yaml`). It now accepts a symlink that resolves to a regular file inside the directory
  that names it and still refuses one that leads out (`runner._zap_api_local_file`). The runner image must be rebuilt.
  (2) The runner's last output keeps 300 characters, and the "nothing to scan" sentence has 320, so the scan page and the
  dead letter showed it cut at the front ("he API document changes data, ..."). The application now maps run-scanner's
  document refusal back to its own whole msgid (`dast_api_spec.runner_refusal`, used by
  `scan_diagnostics_service.scanner_failure_errors` for a ZAP exit 79), which is also translated; any other output is
  shown as before.
- DAST API scans: a passive scan sends reads only, and a document behind the scan login can be fetched (follow-ups of
  DAST-20-E, no migration). ZAP's import requests every operation of an OpenAPI document even with `-S`, so until now a
  document with a POST or DELETE was refused unless the definition allowed operations that change data. Now, when the
  scan does not allow them (no `api_writes`, not active mode), run-scanner removes every operation whose method is not
  GET, HEAD or OPTIONS from the document in the pod, after the document checks, hands ZAP that stripped copy (a path left
  with no operation, `webhooks` and the operations of `components.pathItems` go too) and logs one line with the counts
  of operations kept and removed (no paths); the document the routing source gets is still the original. A passive API
  scan therefore needs neither `api_writes` nor the active confirmation for such a document, and the save and the
  enqueue refuse nothing for a method. A document whose operations are all writes scans nothing: a repository document
  is refused at enqueue with a fixed sentence (the save passes), an address document ends in run-scanner with exit 79
  and the same sentence (ZAP is not started: it would import no URL and fail). An API task that ends with exit 79 is
  not retried: its job goes to dead letter at once with the task's sentences and why (the refused login's path,
  `dead_letter_refused_login`); only an address that did not answer keeps its retry. With `api_writes` or active mode (and the confirmation and the
  host's `active_allowed`) the document stays whole, as before. When the definition has a scan login, run-scanner now
  fetches an address document with the scan token (`Authorization: Bearer`, the login step's own grant, to the target's
  origin only; the address was already required to be on it, and any other is refused before a request; no redirect is
  followed); a repository document is unaffected. The application and the runner apply the same method rule (parity
  test). Turkish through `scripts/i18n.sh` (6 msgids). The runner image must be rebuilt for this.
- DAST Sources card Project picker (SELECTOR-STD-01 follow-up 2, no migration, no new string): "Read from a Project's
  repository" is a `ui.scope_select` in `project` mode over the rows the page already read
  (`options_from_rows`, no added statement), each option showing its repository and provider; a Project whose
  repository cannot be read is drawn disabled with "cannot be read" and the reason as its title. `ui.scope_select`
  has a new backward-compatible `option_state` parameter (`{id: {suffix, disabled, title}}` for Project and
  Environment options); the combobox script keeps a disabled option disabled, never auto-picks it and shows its reason
  when it is typed. The fetch POST now asks `require_offered` before anything is read: a malformed or unknown id is a
  404, a Project the picker does not offer (another Product's, or one with no repository address) is a 403 (before, any
  Project of the Product was tried and a missing address was a flash; another Product's Project was a 404), and a
  disabled option's Project is refused with its reason. A missing or empty `project_id` still asks to choose one.
  Registered as `dast-repo-project` in `SCOPE_PICKERS`; its lint allowlist entry is removed. Audit rows are unchanged.

- Project filter name on CI upload health and Relocated risk (SELECTOR-STD-01 follow-up 4, no migration, no new
  string): both pages filter by the standard Project field name `product_id`. The old names (`project` on
  `/operations/uploads` and `/operations/uploads.csv`, `project_id` on `/advisory/relocated-risk`) are still read for one
  release and mapped to `product_id` (`utils/legacy_project_arg.py`; remove it in 0.9.5, like the metrics `type=`
  alias); a URL naming two different Projects (both names, different ids) is a 400. Every link the app builds uses the
  new name: the CSV button, the pagination, the Project uploads page's installation link, the onboarding "upload health"
  link and both pickers. The CSV export's audit detail now reads `product_id=<id>` in its filter list. Both pickers stay
  flat (the rows carry no Product; showing one would add a join to each of the three upload statements or a query to the
  relocated-risk page). Statement counts are unchanged.

- Retroactive actions scope control (SELECTOR-STD-01 follow-up 3, no migration): the Inventory Watch card's Project and
  Environment checkbox lists are one `ui.scope_select` in `scope` mode (Projects under their Product, their Environments
  under them, filter box, chips, count), posting the same `project_ids` and `environment_ids` with the Preview button.
  The set is `options_for(user, 'report', with_environments=True)` (the page is open to `admin` and `sec_admin`, who get
  every row; anyone else gets what they own and is refused by the page's decorator first) narrowed to the Environments
  that hold a current component list and their Projects, which is what the old lists offered. The preview POST asks
  `require_offered` for every posted Project and Environment before a run is written (404 unknown or malformed, 403 a
  real one the control does not offer); a kind without a scope and a preview with nothing chosen are unchanged. A ticked
  Project now covers all of its Environments (their boxes are greyed and not posted); the scope rule is now a
  union (every Environment of the ticked Projects plus every ticked Environment; before, both together narrowed each
  other, so a Project plus an Environment of another Project previewed nothing). Audit rows are unchanged. Removed:
  `templates/config/_api_token_scope_picker.html` (the last user of `scope_picker`), its `retroInv*` wiring in
  `secops.js` and its lint allowlist entry; `RetroKind.scope_options` is `offerable_environment_ids`. Registered as
  `retro-project` and `retro-environment` in `SCOPE_PICKERS` with harness adapters. Three Turkish msgids (the scope
  sentence, "Projects and Environments", the empty state) through `scripts/i18n.sh`; six old ones are obsolete.
- Added (ISSUE-AUTOBIND-01 part D, migration 261): the approved issue target list and the Project owner's picker.
  Administrators and the security team approve targets (a saved connection that takes issues plus a target on it) on
  Settings › Connected features › Automatic issues, card **Approved targets** (`/config/issue-target-approvals`):
  **Approve** validates first (a definite refusal writes nothing), **Validate** stores nothing, **Remove** deletes the
  entry; the entry and its audit row (`issue_target_approval_create` / `_delete`) commit together. A Project's owner who
  is neither admin nor sec_admin no longer sees the connection and target fields: Project Settings › Issue tracker
  offers one select, *Use the default for this project* (removes the Project's row), *This project's repository* (the
  owner's own repository is implicitly approved; saves a row equal to the automatic target) and one option per approved
  target. The server decides, not the form: the select's own route takes the target from its own rows (the repository's
  address, the approval entry) and answers 403 for a value it did not offer, and `save`, `validate` and `check-workflow`
  refuse an owner's target that is neither the repository nor approved (403, before any tracker is asked; an owner's save
  ignores labels and the provider fields). Admin and sec_admin keep the full form and may post any target, as before.
  The list never gates a working binding (`creation_decision` does not read it): a Project row off
  the list keeps working and is marked **Not on the approved list** on the Project page and **Chosen here (target not
  approved)** on the rollout preview; removing an approval changes no binding and no issue link. Migration 261 creates
  `n_issue_target_approval` from its model (unique `(connection_id, lower(target_ref))`, the connection ON DELETE CASCADE,
  `created_by_id` ON DELETE SET NULL); the catalogue is read first and a re-run runs no statement, 5 s lock timeout,
  nothing backfilled, a pod of the previous release never reads it. The picker is a native `<select>` (a tracker target,
  not a Product, Project or Environment, so `ui.scope_select` does not apply). Statements, measured: the owner's section
  19, the card 4, the preview 9 (one more than part B: the approved pairs, read once), none grows with approvals or
  Projects. `resolve_targets` gains `ignore_own` (what a Project would use without its own row) and `hosts` (a shared
  connection memo); `issue_target_service.repository_target` / `repository_pair` give a Project's own repository.
  Tests that edited the full form as an owner now do it as sec_admin (`test_intg_05_binding_page`,
  `test_intg_06_workflow_block`, `test_intg_08_k31_jira_band`); the preview's statement ceilings go from 18 / 20 to 19 /
  21. User guide (EN, TR), `docs/issue-rules.md`, What's new 0.9.4 (admin, sec_admin), Turkish (40 msgids).

- Metrics bar Project and Environment filters (SELECTOR-STD-01 follow-up 1, no migration, no new string): the two
  selects of `partials/metrics_filters.html` (Posture, Flow, Operations) are `ui.scope_select` (`project` and
  `environment` modes, `kind='filter'`, `embed_all`, the same labels) over `options_from_rows` of the rows
  `_available_filter_options` already read, so no statement is added. The query parameters (`product_id`,
  `environment_id`), the filtering and the answers for an unknown or foreign id are unchanged. The Projects are now
  grouped under their Product in the list. Both are registered in `SCOPE_PICKERS` (`metrics-project`,
  `metrics-environment`) with harness adapters, and their two entries are gone from the lint allowlist.

- Docs (DAST-20-D, no code, no migration): the user guide (EN and TR) describes authenticated DAST scans. A new
  "Scan logins" section on `integrations/dast-routing.md` (`#scan-logins`: who adds a login, the scan client and the
  scan user, the one listed host, the secret that is never shown again and can be replaced, turn off and remove), and
  two sections on `scans/scan-definitions.md` (`#dast-login`: the Scan login and Check address fields, what ZAP sends
  where, the scan page's "Authenticated" line; `#dast-login-refused`: the four refusal sentences, exit code 78, nothing
  scanned or imported). What's new 0.9.4 "Scan a web application that needs a login" for `admin`, `sec_admin` and `po`
  links `#scan-logins`; two Turkish msgids through `scripts/i18n.sh`. The retry of a refused login is not described:
  the code still retries it once.
- DAST scan login follow-ups (DAST-20-D-F2, from the `mscan` acceptance; no migration): a ZAP job whose login was
  refused (`grant_refused`, `target_refused`, `login_missing`) goes to dead letter at once instead of being retried after
  the lease (the same login would fail the same way, and a password grant would cost a second failed login at the
  identity provider); its error names the refusal and says why there was no retry. `grant_failed` (no answer, no usable
  token) keeps its one retry. The scan page's "Authenticated: no" line is one line per reason, and `grant_failed` reads
  "The identity provider gave no token." (nothing refused it). The stage rail shows the scan's recorded exit code, not
  `scanner-zap`'s container 0 beside "exit code 78", and a login that was turned off, gone or unset before dispatch
  fails on the Login step. The sweep's parked-job cleanup (`delete_parked_login_secrets`) now also deletes the MS-07C
  image registry login Secret of a repository job parked in `failed`, which lingered until the retry or the dead letter
  the same way the DAST login Secret did. Same-host-other-port URLs staying in the definition's stream is documented in
  the manual scan agent notes. Turkish through `scripts/i18n.sh`.
- DAST API scans from an OpenAPI document (DAST-20-E, migration 268): a ZAP scan definition gains an API document
  (`api_source`: none, an address on the target, or a file of the Project's repository at a branch or tag). Such a
  definition runs `zap-api-scan.py -t <document> -f openapi -O <target origin>` instead of the baseline, `-S` in passive
  mode. Verified in the ZAP 2.16.1 image: `-S` only skips the active scan, the import still requests every operation of
  the document with generated values, so a scan that does not allow operations that change data (`api_writes`, or
  active mode, with the active confirmation and the host row's `active_allowed`) sends only the document's GET, HEAD
  and OPTIONS operations: the runner removes the others first (see the follow-up entry above). Checks (`services/dast_api_spec.py`,
  mirrored by `scan-runner/runner.py` `zap_api_document_check`): UTF-8 JSON or YAML without aliases, one OpenAPI 3.x or
  Swagger 2.0 document, at most 768 KiB, no `$ref` to another file, every absolute server address (root, path and
  operation `servers`; Swagger `host` and `schemes`) on the target's scheme, host and port. An address is fetched by
  run-scanner in the pod (no redirect followed); a repository file is read when the run is queued through DAST-04's
  repository reader at one commit, stored on the job (`manual_scan_job.dast_api_document`, deferred) and mounted into
  `scanner-zap` only as the attempt's ConfigMap `secops-dast-spec-<job>-<attempt>` (deleted with the pod, a parked job
  and the terminal cleanup). An API scan's Job copies the ZAP image's `.ZAP` and `.ZAP_D` into the `zap-home` emptyDir
  first (`zap-home-seed` init container: the policy `API-Minimal` and the two scripts zap-api-scan.py loads live
  there); a web scan's Job is unchanged. A refused document is ZAP exit 79 with its own sentence and the rail's new
  Document step; the scan login of part D applies (the replacer is set before the import). After a completed run the
  scanned document (artifact-only report kind `zap_api_spec`) is a DAST routing source with `origin='scan'`. The
  definition form, the run page and the scan page show the document source and whether data-changing operations are
  allowed. Turkish through `scripts/i18n.sh`. Deploy: the dispatcher needs `configmaps` (create, update, delete) in
  `scan-runner` (scan runner manifests) and the runner image must be rebuilt; cluster acceptance
  in DAST-20-E-F1.

- Profile Scorecard (PROFILE-02 follow-up, no migration): the developer scorecard moves into the Profile. The own
  Profile gets a fifth tab, **Scorecard**, and the administrator's view of another person (`/profile/<id>`) gets the
  same content as a section under the Overview (there is no tab bar there). Grade, the seven totals, the 12-week trend
  chart and the Assigned Projects table are what `/developer/<id>` drew, with the same numbers: the aggregation moved
  verbatim from the route into `services/profile_scorecard_service.py` (the call to `get_mttr_stats`, whose result the
  page never drew, is gone). The trend chart is drawn by `initScorecardTrend` in `static/js/secops.js` from a JSON
  bridge, with palette colours instead of the inline script's hex fallbacks. `/developer/<id>` now only redirects
  (through `utils/safe_redirect.py`): own id to `/profile/#scorecard`, another person's to `/profile/<id>#scorecard`
  for `admin` and `sec_admin`, a 404 for anyone else and for an id that is no dashboard user; who may see a
  scorecard is unchanged. `templates/developer_profile.html` is removed, and the identity card's "Security scorecard"
  link opens the new tab. The pre-RBAC fallback that opened a scorecard from an integer `NativeAppUser` id is gone
  (nothing linked to it; it now answers 404). Turkish through `scripts/i18n.sh`; What's new 0.9.3; the user guide
  page `you/my-preferences` (EN and TR) and the leaderboard page describe the Scorecard. The Profile page's statement
  budget in `tests/test_profile_02_budget.py` is raised to the measured value.
- DAST metrics (DAST-16, no migration): the Product page draws a "DAST by host" card for a Product that has DAST
  findings in the reader's Projects (the routing page's scope, `visible_project_ids`) or an upload with visit
  evidence, and nothing otherwise. Per host (the routing normaliser's host; findings with no web address are one
  last row): last scan, open findings by severity (the robust-active rule), open routed and unrouted counts; beside
  them the visited-URL count (`routing.visit_evidence.urls`) of the last 8 uploads as a sparkline. The trend is the
  whole upload's count, not a host's (the stored summary has no per-host number), and only uploads to a Product with
  an enabled routing rule carry it. `services/dast_metrics_service.py`: two grouped statements for the card, one for
  the report. The weekly manager report gains an "Open Findings by Scanner Class" table (SAST, SCA, DAST, Secrets,
  IaC, Licences, Other; a class with no open finding is left out, so no DAST row without DAST findings) and its
  e-mail adds one DAST sentence when a DAST finding is open. Turkish through `scripts/i18n.sh`; What's new 0.9.3.
- Selector standard, last two forms (SELECTOR-STD-01 follow-ups): the scan move page (DAST-07) chooses its target
  Project and Environment with the shared selector, and the move now refuses a Project or an Environment the page did
  not offer (403, or 404 for an unknown or malformed one) before anything is written. The Edit Project modal's Product
  is the shared selector too: a person who owns Products picks among those, an administrator among all, and a Project
  the person may not move shows its Product read-only instead of choices that would be refused; a changed Product the
  set does not hold is refused with 403 after the existing move check (its refusal message and audit row are unchanged).
  The lint's allowlist loses these three entries.
- Added (ISSUE-AUTOBIND-01 part C, migration 260): a default issue target for a Product and one for the whole
  installation, written by administrators and the security team only. A project with no target of
  its own now resolves in this order: its own target, its Product's default, the installation default, then the target
  its repository address gives while the automatic switch is on. A default that is switched off, or whose connection is
  disabled or has Issues off, stops the resolution there (`default_disabled`): it does not quietly give way to the
  repository. The defaults are rows of `n_issue_tracker_binding` itself (`scope_type` `product` / `installation`,
  `project_id` NULL, `ck_issue_tracker_binding_scope`, two partial unique indexes), so they carry the Jira issue type,
  security level, priorities and labels, and the Azure DevOps type and paths; nothing is backfilled and the migration
  reads the catalog first and runs under a 5 s lock timeout. One save path, `save_binding(..., scope=)`: the target is
  validated first, a definite refusal blocks, anything else saves with a warning, and the audit row commits with the
  change (`issue_binding_create|update|delete`, the detail names the scope and the Product). The cards are in the
  Product page's Settings window and on Settings › Connected features (`/config/issue-target-default/...`); the Project's
  Issue tracker section says "From Product default" or "From installation default" with a link for those who may change
  it, and the issue form and the rollout preview draw the new layers with real data. Every reader of a Project's own
  row now filters `scope_type = 'project'`; the connection's delete guard counts every scope; `jira_policy_for` and
  `ado_state_names_for` read the Project's row, then its Product's default, then the installation's; a creation takes
  its Jira, Azure DevOps and label fields from the row that answered. Issues already opened never move. A default has
  no Workflow block: a project that needs its own close path chooses its own target.
- Added (DAST-20-D, migration 267): authenticated DAST scans with a bearer token. A Product's owner, an admin or a
  security admin keeps scan logins on the Hosts tab of the Product's DAST routing page (a Keycloak scan client with
  client credentials, or a scan user with the password grant), each bound to one listed host; the secret is stored
  once in a secret setting (`DAST_LOGIN_<id>_SECRET`) and never shown, logged or audited. A ZAP scan definition may
  keep a login of its own host and a check address on the target; a run freezes the login's name, refuses an override
  to another host, and the dispatcher writes a per-attempt Kubernetes Secret mounted into the ZAP container only
  (deleted with the job). The runner gets the token (TLS verified, bounded, no redirect), asks the check address once
  ("Authenticated: yes/no" on the scan page, a Login step on the rail), stops with exit 78 and a fixed sentence when
  the login is refused, and sets the token through ZAP's API as a replacer rule for the target's origin only, renewing
  it before it expires. The runner image must be rebuilt (new `runner.py`). Cluster acceptance:
  DAST-20-D-F1.
- Fixed (DAST-20-D-F1, found on the `mscan` acceptance run, no migration): a scan whose login the identity provider
  refused showed "The token [REDACTED] refused the scan login" on its stage: the log masking reads "token
  endpoint" as a `token <credential>` pair. The refusal sentences (stored and the runner's own) now name the identity
  provider and are held unchanged by both maskings in a test; their Turkish needs `scripts/i18n.sh`. And the login
  Secret of a DAST job parked in `failed` (a refused login, a budgeted retry pending) stayed in the cluster until the
  retry or the dead letter (5 to 6 minutes on `mscan`): the sweep's cleanup pass now deletes it as soon as the job
  is parked (`scan_runner_service.delete_parked_dast_login_secrets`); a retry writes its own attempt's Secret.
- Test (0.9.4 full run): the runner dependency check (`tests/test_adv_15_content_index_collector.py`) treats an import
  inside `try: ... except ImportError` as optional, so DAST-20-E's YAML reader (PyYAML in ZAP's image, a refusal
  where it is missing) no longer fails it; an unguarded third-party import still does.

## [0.9.3] - 2026-10-25

- Fixed: the rate limiter takes its store from each app's own environment, so an app built without Valkey never
  keeps the store an earlier app in the same process named (a test-order failure in the 0.9.3 release run; no
  production effect, production always has Valkey).

- Platform DAST scans are turned on from the UI: the ZAP image is a Settings › Runner setting (admin only, pinned by
  digest, audited, like the runner image), and ZAP is added under Enabled scanners. Every other per-scanner image stays
  deploy configuration.

- The ZAP image for platform DAST scans is a Settings › Runner setting (ZAP-IMAGE-UI-01): **ZAP image** (`MANUAL_SCAN_IMAGE__ZAP`) and **ZAP image digest**
  (`MANUAL_SCAN_IMAGE_DIGEST__ZAP`), built like the runner image: admin only, a tag without a digest is refused, each
  change is a settings audit row with the old and new value, and an empty image keeps platform DAST off. The gate
  (Run scan, the schedule, the API and the **ZAP image** row of Scan readiness) reads the database value first and the
  environment as the fallback, on every request, so a saved value counts at once with no restart. Every other
  `MANUAL_SCAN_IMAGE__<SCANNER>` stays deploy configuration (`ENV_ONLY`; ZAP is the one named exception,
  `setting_key_policy.ENV_ONLY_EXCEPTIONS`). The sentences that said "set it in the deployment" now point to Settings ›
  Runner; the user guide and What's new (0.9.3, admin and sec_admin) say where to set it.

## [0.9.2] - 2026-10-25

- Fixed (0.9.2 release run): Project management no longer fails for a signed-in person who is not an administrator
  (the Create Project form, whose Product picker has no options for them, is drawn only for administrators and
  security admins, as its button and its POST already were); the user guide's refused-address list no longer
  names a loopback address or a local host name, so the public site passes its checks; the unused picker messages
  `scan.select_environment` and `scan.select_project` are removed; the tests that pinned the old picker markup, the
  four 0.9.2 What's new entries and the Create Project 404 now follow the current contracts.

- Platform DAST scans (DAST-20 A, B, C): Product owners list the hosts the platform may scan; a Project maintainer
  saves a DAST scan definition (one web address for one Environment, passive by default, active only with the host's
  permission and a confirmation); it runs from Run scan, on a schedule or from CI by its name, in a digest-pinned ZAP
  container, and a run of the exact saved target closes the findings it no longer sees. Off until an administrator
  sets the ZAP image and adds ZAP to the scanners (migration 265).
- Profile overview (PROFILE-02): an identity card and tabs; open work, 30 and 90 day contributions, a 12-month
  activity calendar and the last 20 actions. Admins and security admins can open another person's profile, audited
  (migration 266, an audit log index).
- One Product / Project / Environment selector everywhere (SELECTOR-STD-01 parts 5 to 11): Run scan, schedules,
  reports, issue rules, the CI wizard, onboarding, metrics, teams and list filters; every form that takes an id
  checks it against what it offered. A lint keeps new hand-written selectors out.
- Automatic issue target preview for admins (ISSUE-AUTOBIND-01 part B), before the switch is turned on.
- Page titles escape plain text (hardening; no page was affected).

- **Scan definitions list: the buttons of a DAST (ZAP) definition follow who may start it (DAST-20 follow-up).**
  **Schedule** now shows on a ZAP definition, which is always bound to one Environment and is scheduled in it, and links to
  Scan schedules with the definition chosen; a repository definition bound to an Environment still has none, as a
  schedule runs every Environment. **Run now** and **Schedule** show on a ZAP definition only to a maintainer, owner,
  admin or security admin (`dast_scan_service.can_start`), never to a developer, whose click used to end in a 403, and
  **Run now** goes straight to the DAST run page. While ZAP is not set up on this installation, those people read the
  reason in place of the two buttons. The definition form no longer says a DAST definition "starts running when this
  deployment's scan runner supports ZAP": it runs from Run scan, on a schedule or from CI once an administrator has set up
  ZAP, and the ZAP image row of Scan readiness says whether that has been done. Turkish: the DAST active mode and active
  scan texts say "etkin", as the glossary does (six messages that said "aktif"). The user guide pages drop the workaround
  sentences. `tests/test_dast_20_list_fixes.py`.
- **Issue targets preview: see where every project's issues would go before turning automatic targets on
  (ISSUE-AUTOBIND-01 part B).** New page `/config/issue-targets` for admin and sec_admin (a 404 for every other role):
  each Project with its Product, environments' repository addresses, the target `resolve_targets(preview=True)` gives
  (it is called once for all Projects, so the automatic targets show while `ISSUE_AUTO_TARGET_ENABLED` is off), the
  layer and the problem sentence; counts per layer on top (each links to its filter); filters by layer, problem and
  text. **Check targets** (POST `/config/issue-targets/check`) runs `validate_target` once for each distinct
  (connection, target) pair of the rows shown, live and in order, at most 150 pairs and 80 seconds in one request
  (`CHECK_LIMIT`, `CHECK_BUDGET_SECONDS`; the rest is marked "Not checked"), and shows OK, a warning, or the fixed reason
  per row; a crash shows a reference, never exception or tracker text. The page writes nothing: no setting, binding,
  link or audit row. The statement count does not grow with the number of Projects. New `routes/issue_target_preview.py`
  and `services/issue_target_preview_service.py`; `SettingSpec.help_link` puts "Preview the targets before turning this
  on" under the switch (admin and sec_admin), and the Project's "switched off" note links the page. No migration. What's
  new entry under 0.9.2 for admin and sec_admin. Tests: `tests/test_issue_autobind_b_preview.py`,
  `tests/test_issue_autobind_project_page.py` (the link).
- **The Product / Project / Environment selector standard is written down and linted (SELECTOR-STD-01 P11, internal).**
  The frontend notes get the rule: a scope choice is `ui.scope_select` over `options_for` (or
  `options_from_rows` for a page's own rows), a new one registers in `SCOPE_PICKERS` with a harness adapter, and the
  POST that takes the id runs `require_offered` before it writes. `tests/test_selector_standard_lint.py` fails a
  hand-written `<select>` named after a scope field, and a second macro that draws one, outside a commented allowlist
  (seven selects and one macro, each with its reason; the follow-ups are in the plan). No page changes.
  `tests/test_scope_select_macro.py` holds one assertion for each parameter later parts added (`placeholder`,
  `extra_options` / `extra_first`, `attrs`, `required=False`, `option_data`, `embed_all`, `environment_name` /
  `selected_environments`).
- **User guide and agent notes for platform-run DAST scans (DAST-20 docs, English and Turkish).** `integrations/dast-routing`
  has a Hosts section (who writes the Product list and the installation-wide list, exact names against the `*.` suffix,
  port, plain http, the active-scan permission, and what is refused: IP addresses, localhost, user info, a query).
  `scans/scan-definitions` has "DAST scan definitions" (the target, an Environment without a repository, spider time,
  passive and active with its confirmation, the stream title and service). `scans/manual-scans` has "Running a DAST scan"
  (who may start, what must be set up, the "Web address (DAST)" section, the three override cases with their effect on the
  stream and on closing findings, "Update the definition") and "Scheduling a DAST scan". A new page
  `scans/dast-from-ci` explains `secops_scan_trigger "...definition=<name>"` and the API without `ref`, the `target`
  host in the 201 and why a developer's self-service token is refused; it says the shared GitLab template accepts the call
  from a later template release. The manual scan agent notes have a "DAST (ZAP) jobs" section (pod shape, the gate, the
  close rule, the re-import with a numeric build id, the per-host limit, the readiness rows). Both user-guide sites build
  with `mkdocs build --strict`; the lint's REF-01 on the new endpoint names passes once `userdocs/inventory.json` is
  regenerated.
- **`ui.page_head` escapes plain text (security hardening).** The macro printed `subtitle`, `meta` and `actions` with
  `|safe`, so a plain string that carried user data (a description, a name) became markup on the page; the profile page
  nearly shipped it. The `|safe` is gone: a Markup value (a `{% set %}` block, `|e`, a template `_()` text) prints as it
  is and a plain `str` is escaped. Every caller in `templates/` already passes one of those, so no page changes;
  Python-side values that carry markup must now be a `markupsafe.Markup` built from trusted text. Test:
  `tests/test_page_head_escape.py` (a `<script>` in a plain subtitle, meta, actions, badge and title is escaped, a Markup
  value keeps its markup).
- **The CI wizard offers "ask Sabotix to run the saved definition" for ZAP (DAST-20-C).** Step 3 of the ZAP Scan
  recipe on GitLab has a second choice beside "run ZAP in the pipeline": it asks for an existing Project and
  Environment, lists the Environment's saved ZAP definitions the person may see (the first that can run is selected;
  one that cannot is grey with its reason), and writes the one-line `secops_scan_trigger … "definition=<name>"` call of
  `ci_scan_trigger.zap_platform_run` from the names in the database (copy and download; no ref, no web address, no
  secret). A Project with no ZAP definition gets a link to the definitions page instead of text; other CI tools show
  the choice off with the reason. The platform mode and the onboarding wizard's GitLab snippet now call a ZAP
  definition with `start_dast_scan` (no `ref`) through `gitlab_ci_snippet(dast_definitions=)`. The browser no longer
  blocks the form on the pipeline's own required fields (the ZAP address) when a platform mode is chosen. Test:
  `tests/test_dast_20c_wizard.py`.
- **The report pages use the shared selector, and each report POST asks the set it offered (SELECTOR-STD-01 P7).** One new
  action class, `report`, in `services/scope_options_service.py`: the owner rule of RPT-01 K1 and the evidence-pack rule
  of AUD-01 (the Projects the person owns, admin and sec_admin every one, a manager none; the Environments of those; a
  Product only as a whole when every Project in it is owned). It adds no permission: `scan_report_access` and
  `require_product_access('owner')` still decide who may request or open a report, and the set agrees with them (held by
  `tests/test_scope_pickers_option_sets.py`). Posted field names are unchanged.
  - **Issues report filter (F4).** The Project filter is `ui.scope_select` (`filter`, `project`) over `options_for(user,
    'view')`, the page's own grant family, with the Product control in front when the viewer reaches more than one Product
    (`project_id` and `product_type_id` as before). The old list came from the Product cache with the excluded-type
    settings applied while the table did not apply them, so a Project of an excluded type had rows but no entry in the
    filter; the filter now offers every Project the table can list. One statement for staff, two for anyone else, instead
    of the cache read and a Product query.
  - **Environment step of the scan report, comparison and schedule forms (A15).** `ui.scope_select` (`environment`) over
    `options_for(user, 'report', kind='environment', project_id=...)`, one statement beside the owner decorator's own
    check. The three create POSTs ask `require_offered` after the existing 404 for an Environment of another Project and
    before the pending count or anything written.
  - **New schedule for project (A16).** `ui.scope_select` (`project`) over `options_for(user, 'report')`; `_schedule_projects`
    is gone. The picker's GET redirect still hands the check to the next step's decorator.
  - **Evidence pack scope (A17).** The checkbox tree is `ui.scope_select` in `scope` mode (filter box, chips, count, a ticked
    Product or Project greys what it covers); the mode gained the Environments under their Project (`environment_name`,
    `selected_environments`) and `ScopeOptions.partial_products` (a Product the person owns only in part is a heading with
    "You may act on only some of its projects." and is never accepted). The POST asks `require_offered` for every ticked
    id before the pending count: an id that names no row is a 400 with its own sentence, a real id outside the set the
    existing 403 with the pack's fixed reason, the form kept. The queue's own `PackAccessDenied` check stays. The page reads
    its tree from `options_for(user, 'report', kind='project', with_environments=True)` (one statement for staff, two
    for anyone else, plus the Environments) instead of `audit_evidence_pack_form.picker`, which is removed.
  - `options_for` gained `with_environments` (`report` only); nine pickers are registered in `SCOPE_PICKERS` with harness
    adapters; `tests/test_scope_pickers_option_sets.py` holds the new class, its statement ceilings and the POST checks.
    One new Turkish string ("The scope names a product, project or environment that does not exist.").
- **The scanning pickers and the DAST routing target use the shared selector; the schedules POST asks the set it offered
  (SELECTOR-STD-01 P5, F9 and A18).**
  - **Where a scan may start is one rule (A12).** `routes/manual_scans._runnable_environments` is now a thin reader over
    `options_for(user, 'scan')` (developers start repository scans, DAST stays maintainer and up through its own check; a
    read-only role gets nothing). The Run scan page draws Product, Project and Environment as one `ui.scope_select`
    `target` cascade (the page's own `initScanTargetCascade` is gone); only the Environment select posts
    `environment_id`, each option still carries the branch it was last scanned on, and the empty state is the macro's
    band with the same sentence. The Environment query reads columns, not whole rows, and judges the exclusion policy once
    per Project instead of once per Environment.
  - **Schedules (A13, plan finding 2).** The Project picker is `ui.scope_select` over a new `schedule` action (the Projects
    of `scan` at maintainer level plus the Projects with a live, turned-on ZAP definition, which need no SCM Environment).
    The POST asks `require_offered` over the same set before anything is written: a Project the person maintains but
    that has no active Environment with a repository and no live ZAP definition was accepted though the form never
    offered it; it is now a 403 (404 for an unknown id). The excluded-by-policy and no-Product messages are unchanged.
  - **Scan definition Environment (A14).** The control is `ui.scope_select` over the Project's Environments the page
    already read (a ZAP definition needs one; any other scanner may stay open to every Environment, never auto-picked).
  - **Scans list (F9).** The Environment filter is `ui.scope_select` (`filter`), over the Environments of the jobs the
    person may see, read in the one statement the page always made, now with the Project's name joined in (the old page
    read it per row). The query parameter is unchanged.
  - **DAST routing rule (A18).** "Send to Project" is `ui.scope_select` over the Projects of the rule's Product the person
    may manage, and the save asks `require_offered`: a Project of another Product is a 403 (404 for an unknown id)
    before the rule service is asked, where the form came back with a 400 and the sentence "same Product as the rule".
  - Service: `options_for` gains the `schedule` action, `read` offers every Environment without a Project (the Scans
    list), and `restrict_environments`; `options_from_rows` takes Environment triples; the macro takes `option_data` and
    `embed_all`; `initScopeSelect` keeps every `data-` attribute of an option through a re-render. Five pickers join
    `SCOPE_PICKERS` (`schedules-project`, `scan-definition-environment`, `scans-list-environment`,
    `dast-route-target-project`, and `run-scan-environment` now describes the target cascade).
- **ZAP heap follows the container's memory, and a path-only override is described truthfully (DAST-20-B-F1
  follow-ups).** No migration; the runner image must be rebuilt.
  - **ZAP's JVM heap is sized from the container.** `zap.sh` reads only cgroup v1, so on cgroup v2 it took a quarter of
    the node's memory, which can pass the 3Gi limit and get a large or active scan OOM-killed. `run-scanner` now writes
    `$HOME/.ZAP/.ZAP_JVM.properties` with `-Xmx` at 60% of the container's limit (cgroup v2 `memory.max`, else v1;
    floor 512m); without a numeric limit it writes nothing. One log line names the heap.
  - **Another path of the same host no longer says "scans only that path".** `zap-baseline.py` always spiders from the
    host root, so Run scan's preview and the scan page now say that ZAP starts from the given address, may follow links
    across the whole host, and that nothing is closed.
  - Developer note: ZAP's own log lines carry full URLs (the runner's first line names the host only); the log is for
    maintainers and is not filtered (manual scan agent notes, "DAST (ZAP) jobs").

- **Two fixes to the ZAP scan runner found by the `mscan` acceptance (DAST-20-B-F1).** No migration; the runner image
  must be rebuilt.
  - **The visited-URL list is written again.** ZAP 2.16.1 loads the scan hook with `SourceFileLoader.exec_module` on a
    bare module, which has no `__file__`; `zap_pre_shutdown` failed with `NameError`, no `zap-urls.txt` was written,
    and every passive run on the saved target closed nothing ("Nothing was closed"). The hook now takes its directory
    from its code object. The runner test's fake `zap-baseline.py` loads the hook the way ZAP does.
  - **The recorded ZAP version is ZAP's, not Java's.** `zap.sh -version` right after a scan cannot take ZAP's home (the
    daemon is still shutting down), prints only "Found Java version 17.0.17" and exits 1; that was stored as ZAP
    17.0.17. The version now comes from the XML report's root element, and `zap.sh -version` counts only when it exits 0
    and prints the version alone on a line.
- **The action pickers of seven forms use the shared selector, and each POST asks the set it offered (SELECTOR-STD-01 P10).**
  `ui.scope_select` (kind `action`) over `options_for`; the posted field names are unchanged, and each POST now calls
  `require_offered` before anything is written: a malformed or unknown id is a 404, a real id outside the set a 403
  (where a form error or a flash used to answer).
  - **Issue rules form (A4).** The Project and the Product of a staff member's new rule: `project` mode with a Product
    control in front, and `product` mode, over `options_for(user, 'manage')`. The save asks the set for the scope id the
    type names (an empty id is still the engine's own message at the field).
  - **Create Project (A6).** The Product, with "No Product" as the empty first choice and "New Product…" as the page's own
    choice; any other id is asked of the set.
  - **Repository discovery (A7).** The Product of each review row, in `templates/config/partials/discovery_product_select.html`;
    "New product…" stays; the import asks the set for every row that is not left out, before the repositories are fetched.
  - **Package registry routing rule (A8).** The Project scope, with "Global" as the empty choice.
  - **CI integration wizard (A10).** The Product of step 3 (the Project and Environment stay free names, an upload may
    create them), through a new `upload` action of `services/scope_options_service.py` (admin and sec_admin every Product,
    anyone else the Products of the Projects they hold a real grant on). A person with no Product sees the control's
    empty state with the same sentence as before. The token POST asks the set when it carries a Product id.
  - **Onboarding (A11).** The Product of step 1 ("New product…" stays) and the Environment of the CI step; the Product POST
    asks the set (a missing Product is a 404, it was a 400 form error), and so does the CI step's "Done".
  - **New finding (A19).** The Environment, over `options_for(user, 'manage', level='developer')` for the Project in the
    URL; an Environment of another Project is a 403 (it was a flash).
  - `ui.scope_select` gained `placeholder`, `extra_options` / `extra_first` (choices of the page that are not ids, which
    also keep the control from showing the empty state), `attrs` and `required=False` (an optional choice is never picked
    for the person). Nine pickers are registered in `SCOPE_PICKERS` with harness adapters. Statements: none added on the
    onboarding, wizard, Create Project pages (rows already read are wrapped); the routing page swaps its Project query
    for the set's; the Issue rules form and the New finding form each read the set. Not done: A18 (DAST routing).
- **An administrator can open another person's profile (PROFILE-02 part 3).** `GET /profile/<user_id>` (the
  `dashboard_user.id`) shows an administrator or a security administrator another person's identity card and Overview
  (open work, contributions, activity calendar, recent actions, Account) under an info band that says whose profile it
  is and that the view is audited. Preferences, API tokens, Security and the account-console link are the person's own
  and are not drawn (no tab bar either). Everyone else, a manager included, gets a 404 identical to an unknown id (no
  existence oracle); a person's own id, whatever the role, redirects to `/profile/` through `safe_local_path`. The
  feed's links follow the viewer's access, the numbers that open the viewer's own lists (My queue, approvals, review
  cases) are drawn without links, and the text speaks about the person (`own` flag of `profile_overview.html`; the new
  template is `profile_person.html`). Each view writes one `profile_viewed` audit row (`human_actor` of the viewer,
  target type `user`, best-effort `log_action`; SIEM through the audit outbox, event id `1020`); a refused request and an
  own-id redirect write none. `profile_viewed` joins `NOISE_ACTIONS`, so it never shows in a calendar, counter or feed.
  Entry points: the name on the User management page links to the profile, and the developer scorecard has a
  **Profile** link (the identity card already links back); folding the scorecard into the Profile is not in 0.9.2.
  `initProfileTabs` now scrolls the calendar to today also when there is no tab bar. The contribution tile "decisions
  you made" now reads "decisions made" (it is drawn for another person too). User guide (EN and TR,
  `you/my-preferences`): the Overview, the tabs and the admin view. Two What's new entries under 0.9.2 (everyone: the
  Profile overview; admin and sec_admin: opening another person's profile). Turkish through `scripts/i18n.sh`. No
  migration.
- **CI and schedules run a saved DAST (ZAP) definition (DAST-20-C).** No migration.
  - **`POST /api/v3/scans/`** takes `definition=<name or id>` of a ZAP definition. `ref` is absent or empty; a `ref`
    with a value is a 400 naming the field (never ignored), and so are `image_ref` and `image_registry_id`. The
    token's scope, the DAST host list at enqueue (and again at dispatch) and the one-DAST-scan-per-host limit apply
    exactly as on the DAST run page. Every job answer now carries `target`: the host only (no scheme, port or path)
    for a DAST scan, `null` otherwise, and a DAST job's frozen configuration is returned without the address that has
    a path. A token cannot start a DAST scan unless its maker could: an administrator's token
    stands for staff, a self-service token acts as its maker on every call, so a developer's token is a 403.
    `GET /api/v3/scans/definitions/` lists ZAP definitions. The job contract's `ref` is nullable
    (`api_v3_contract.py`), `docs/import-api-v3.md` and the Turkish document describe the DAST start.
  - **Schedules.** A ZAP definition can be scheduled: it runs in its own Environment with no repository, no ref and no
    SCM address, at the schedule's time (that is its scan window). The Schedules page lists Projects that have a ZAP
    definition, offers the definition, and shows the red active-scan line on the form and in the table, as the run page
    does. The scheduled enqueue goes through the same path as Run scan, so the host list, the per-host limit and the
    dispatch re-check apply to every scheduled run; the existing per-slot claim is the only claim.
  - **CI generator.** `ci_scan_trigger.zap_platform_run` writes the ZAP recipe's second variant, "ask Sabotix to
    run the saved definition" (`secops_scan_trigger "product_name=..." "project_name=..." "environment=..."
    "definition=<name>"`, no ref); `gitlab_ci_snippet(dast_definitions=...)` starts such definitions without a `ref`.
    The change `secops_scan_trigger` needs in ci-cd-templates is in DAST-20-C-F1.

- **The read-only Product, Project and Environment filters use the shared selector (SELECTOR-STD-01 P9).**
  - **Risk acceptances and False positives lists (F3).** The Product and Project filter draws `ui.scope_select`
    (`project` mode with a Product control in front, `filter` kind) over the Projects the viewer may read; the Project
    list follows the chosen Product (in the browser; without JavaScript it lists every readable Project under its
    Product's heading). The field names (`product_type_id`, `product_id`, the older Product spellings) and the 404 for
    a Project the person may not read are unchanged. The form is `templates/partials/fpra_scope_filter.html`;
    `ui.product_project_filter` is deleted.
  - **Components overview (F5).** The same pair, offering the Projects that have an inventory and their Products.
  - **Environment filter of a Project's Components, Upgrade plan, Licences and Upload health pages (F6).** One
    `environment` control over the Project's own Environments, through a new `read` action of
    `services/scope_options_service.py` (every account reads every Project, the baseline viewer;
    a deactivated one none).
  - **CI upload health (F7) and Relocated risk (F8).** The Project filter is `ui.scope_select` over the Projects with a
    row in the viewer's scope; the fields stay `project` and `project_id`, so a saved link keeps working.
  - **Dependency updates (F10).** The project picker is a real GET form (`?project=<slug>`, the parameter the page's
    script already kept in the address): without JavaScript the table now shows only that repository's rows (the
    others are hidden, and the counter follows); a slug that is none of the reader's repositories lists nothing. With
    JavaScript the choice still applies at once and the button is hidden. Its choices are repository slugs, so it is
    not a `ui.scope_select`.
  - No statement was added: each filter wraps rows its page already read (`options_from_rows`), and
    `tests/test_scope_pickers_option_sets.py` holds every one of them to `options_for`. Not done: F9 (the Scans list
    Environment filter), whose files another change is editing.
- **The Profile page has an identity card and four tabs, and an Overview of the person's own work (PROFILE-02 part 2).**
  `/profile/` is now GitLab-like. Left, an identity card: initials avatar, name, e-mail, role, "Member since" (the
  first sign-in the audit log records, else "Unknown"), last sign-in, team chips, Product and Project counts and a
  link to the person's `/developer/<id>` security scorecard. Right, the tabs Overview, Preferences, API tokens (only
  for who may have tokens) and Security. Every panel is drawn by the server in the one request; the old sections keep
  their ids, and the new `initProfileTabs` (`static/js/secops.js`) opens the tab that holds the URL's fragment, so
  `/profile/#hints`, `#language`, `#report-emails`, `#api-tokens`, `#security` and `#account` (and the redirects of
  `/preferences/*`) land where they did. Arrow, Home and End move between the tabs.
  - **Overview.** Open work (open, Critical, High, SLA breached and pending approvals as a KPI strip, each number
    linking to the list behind it, the severity mix, and the review cases assigned to the person); contributions (the
    last 30 days big, the last 90 small, a zero drawn muted); a 12-month activity calendar that is a real table with
    a caption and a text in every cell (it scrolls inside its card on a phone and opens on today); the last 20 actions
    as a translated sentence each, the target linked only when it exists and the person may open it ("no access" and
    "deleted" are plain words, and the free-text detail of an audit row is never shown); the Account lists. A new
    person sees an empty state for each block. Times are in the instance zone.
  - The layout answers to the page's own width (container queries), so it works at 400px without a sideways page
    scroll. `ui.kpi_strip` cells accept an optional `aria_label` (default unchanged). Turkish added with
    `scripts/i18n.sh`. The admin view of another person, its audit row and What's new come with part 3.
- **The team grant pickers and the metrics Product filter use the shared selector (SELECTOR-STD-01 P6 and P8).**
  - **Teams (P6).** "Assign Project Access" and "Assign Top-Level Product Access" on a team page draw
    `ui.scope_select` (`project` and `product` modes, action `grant`) over `options_for(user, 'grant')`, the same
    `team_grant_scope` the two POST routes ask through `may_grant_team_access`; who may grant is unchanged. The list
    with its filter box (`initSelectFilter`, removed from `secops.js`) is a dropdown, a search box from 8 options, with
    the Project's Product as a heading. The footer's "Grant Access" button is now disabled when the owner owns nothing
    to grant (its flag was set after the footer was drawn, so it never was). The page no longer reads every Project
    and Product for a viewer who cannot manage the team.
  - **Metrics (P8).** The Product filter on Posture, Flow and Operations is `ui.scope_select` (`product` mode,
    `filter`) and posts `product_type_id`, the Product's id, not its name. `type=` (the name) is still read for one
    more release and is removed in 0.9.3 (a comment in `resolve_metrics_scope` says so); `metrics_url` and the old-tab
    redirects build the id form. A Product id outside the person's visible Projects is a 404, as an unknown one; an id
    and a `type=` naming different Products, or a Project of another Product, is a 400. The Product list reads
    `info.type_id` from the project index query already made, so no statement was added. A Project without a Product
    no longer shows an "Unknown" Product that could only answer 404.
- **The numbers behind the Profile overview, service layer only (PROFILE-02 part 1, migration 266; internal, no page
  yet).** A new `services/profile_metrics_service.py` reads, for one person and a moment: the 12-month activity
  calendar (53 Monday-first week columns, days cut in the instance zone Europe/Istanbul), the 30- and 90-day
  contribution counters (triage decisions, false positives, risk acceptances requested, approved and rejected, notes,
  issues opened, scans started), the first sign-in, the last 20 actions as structured rows (an action key and its
  target, never the free-text detail; a link only to what the viewer may open) and "my open work" (open findings by
  severity through the Findings page's own query, SLA breaches, review cases, risk acceptances waiting for the
  person). Only the person's own human audit rows count: system and token rows, sign-ins and the person's own
  preference changes never do. Every reader runs a fixed number of statements, whatever the data.
  - **Pending approvals.** New `risk_approval_service.pending_for_approver(user)` lists the pending risk acceptances
    a person may decide in at most four statements. `is_eligible_approver` is split so both use one rule
    (`_decide_eligibility`); its answers and reasons are unchanged.
  - **Migration 266** builds the partial index `ix_audit_log_user_timestamp` on `audit_log (user_id, timestamp DESC,
    id DESC) WHERE user_id IS NOT NULL` (25 MB per 650,000 human rows; measured on a million synthetic rows, a heavy
    user's calendar read went from 68.8 ms to 19.3 ms and the counters from 348 ms to 35 ms). It reads the catalogue
    first, builds under a 5 s lock timeout, writes no data and is safe under a rolling deploy.

- **The platform runs a saved DAST scan definition with ZAP (DAST-20-B, no migration).** Run scan gains a "Web address
  (DAST)" section: the ZAP definitions a person may start, each opening its own run page with the saved target
  read-only, its stream and service, mode, spider minutes, last run and import, and the Product's routing rules for the
  host. A Project's maintainers and owners, admins and sec_admins start a DAST scan; developers and read-only roles do
  not. Runs only while the deployment pins the ZAP image (`MANUAL_SCAN_IMAGE__ZAP`, with
  its digest inline or in `MANUAL_SCAN_IMAGE_DIGEST__ZAP`, deploy configuration) and ZAP is among the enabled scanners;
  otherwise a ZAP definition stays saved, not run, and readiness says why (`zap_image`).
  - **Override for one run.** The page states the effect before anything runs: the same address after normalisation
    is the saved stream and closes; another path of the same host is the saved stream and closes nothing; another host
    (it must be on the host list) opens a separate stream `DAST <name> (ad hoc)` with service `<service>-adhoc` and
    closes nothing. "Update the definition" (maintainers) first saves a new version with the new target, then runs it
    as the saved one. Mode and spider minutes are never chosen at run time, and an active definition cannot be pointed
    at another host. The enqueue audit row names the target host, the mode and any override.
  - **The job.** A `manual_scan_job` of kind `dast`: no repository, ref, commit or clone Secret. Init containers
    `runner-tools` (the runner image copies `runner.py` and `run-scanner` into an emptyDir) and `scanner-zap` (the
    pinned ZAP image, uid 1000, the restricted security context, read-only root filesystem with emptyDirs for
    `/zap/wrk`, `$HOME` and `/tmp`, no Secret), then the uploader. `zap-baseline.py` (passive) or `zap-full-scan.py`
    (active, only with the definition's confirmation and the host row's `active_allowed`) with DAST-13's flags
    `-t -m -T <spider+10> -I -x -r --hook`, from the frozen snapshot only. Admission refuses a ZAP container outside a
    DAST pod, a Secret or extra volume in it, a writable `runner-tools` and an image other than the configured one.
    Resources: request 1 CPU / 1Gi, limit 2 CPU / 3Gi / 2Gi ephemeral (`MANUAL_SCAN_RESOURCES__ZAP__*`).
  - **The runner.** run-scanner asks the target first (5 s connect, 20 s read, TLS verified, no redirect, every 5 s for
    up to 120 s); no answer is exit 78 and ZAP is not started. A scan hook marks the stages and writes the list of
    URLs ZAP visited; the XML report, the HTML report and the list are uploaded (the last two as artifact-only kinds
    `zap_html` and `zap_visited_urls`). A run that exits 0, 1 or 2 without a report is recorded as 3. The log names the
    target's host, not its path. The runner image must be rebuilt for the new `runner.py`; it gains no binary.
  - **Allow-list twice and one scan per host.** The host list is asked at enqueue and again at dispatch: a row removed
    or turned off in between ends the job (dead letter, the Environment's slot freed) with a sentence naming the host.
    A second DAST scan of a host that has one queued or running is refused, across Environments and Products.
  - **The import.** The ZAP report is re-imported into the definition's stream (`DAST <name>`, its service; no branch,
    no commit; tagged `dast`; build id `job id * 1000 + attempt`, a plain integer, so same-day runs are ordered), with
    the stored visited list as the import's visit evidence, so DAST routing closes per Project only what was visited. A platform run closes findings (`close_old_findings`) only when it scanned exactly the saved
    target, completed (exit 0, 1 or 2 with a report) and wrote its visited list; every override
    and partial run only observes.
  - **The scan page.** A DAST job shows Mode (active in red), Target (the full address for maintainers), Stream, the
    override line, the visited URL count with the list's download, whether the run closed and why not, the routing
    summary and ZAP's HTML report (maintainers). The stage rail has no Checkout for a DAST job; the ZAP stage shows
    Reachability, Spider and passive (or active) scan, and Report, from the runner's `SECOPS_STAGE` markers.
  - **Not yet:** the API trigger and schedules do not start a ZAP definition (DAST-20-C and later); the outbound page
    lists the new path "ZAP add-ons and DAST targets" (zap-baseline.py updates ZAP's add-ons before it scans).
- **A DAST scan definition and the DAST host allow-list, saved but not yet run (DAST-20-A, migration 265).** A scan
  definition can now be made for scanner ZAP: one web address for one Environment (which needs no repository), with
  spider minutes (1 to 30, default 5), a mode (passive by default), a service name (default `web`) and a stream title
  (`DAST <name>`, written once when the definition is created and kept when it is renamed). Nothing runs yet: Run
  scan, schedules, the API list and the CI trigger do not offer a ZAP definition, and a run is refused with a fixed
  sentence; a ZAP definition is never a Product template and takes no extra arguments (the list is empty and the
  protected flags stay protected).
  - **Host allow-list.** A new Hosts tab on a Product's DAST routing page lists the hosts the platform may scan.
    A web address is saved only when its host is on the Product's list or on the installation-wide list, with its
    scheme (https; plain http is a per-host choice) and port; the application never looks a name up. The Product's
    owner, an admin and a sec_admin write the Product's rows (a Product or Project maintainer does not); only an
    admin writes an installation-wide row, exact or `*.example.com` (a suffix covers the names below it, not the
    apex). Rows can be turned off and removed; the hosts of the Product's routing rules are offered as one-click
    adds. Every change writes an audit row (`dast_scan_host_added`, `_removed`, `_disabled`, `_enabled`).
  - **What is refused at save.** A scheme other than http or https, user info, a query or fragment, an IP address in any
    spelling (v4 and v6, decimal, octal, hex, short, full-width), `localhost` and `*.localhost`, a bad port, and a host
    that is not listed (the sentence names the Product's Hosts tab). Host and port are normalised (lower case, IDNA,
    default port dropped) before they are compared.
  - **Active mode** is saved only with an explicit confirmation (who, when and for which host are recorded on the
    definition and in its audit row) and only when the host row allows active scans; a changed host asks again.
  - **Schema (migration 265, additive).** `n_dast_scan_host`; on `manual_scan_job` the columns `kind` (default
    `repository`), `target_url` and `target_host`, `ref` and `commit_sha` now nullable, and a partial index on
    `target_host` for the in-flight statuses. Nothing is backfilled; the previous release's pod never reads the new
    columns. New capability `product.dast_hosts`.

## [0.9.1] - 2026-10-25

- DAST: ZAP findings keep one identity across runs (the query no longer makes a new finding), site-wide header alerts
  are one finding per host, and "ZAP is Out of Date" is no longer a finding. An identity change: the first ZAP upload
  after the deploy closes the old rows and opens new ones once.
- DAST: secrets in scanner evidence (headers, tokens, cookies, secret-named parameters) are masked when the report is
  read; Burp, Nuclei and GitLab DAST findings keep the request and the response; a tracker issue carries the evidence.
- DAST: delete a whole scan with its findings, and move a whole scan to another Project of the same Product
  (migration 264); the routing page explains the no-rule state and counts closed findings per unrouted path; the
  finding page of a never-closing scanner says whether the last scan reported it.
- One Product / Project selector: the admin API tokens page (a chosen Product greys only its own Projects, every row
  once), image registry logins, the prioritization engine and the Findings, Triage and My queue filters use it; a
  Findings filter offers only the Projects you hold a grant on.
- An auto-triage job no longer reports success for a review it did not write.
- **The admin API tokens page, the image registry login bindings and the prioritization engine assignment use the one
  scope picker (SELECTOR-STD-01 P2, P3).** The Products and Projects of a new API token (Integrations > API tokens) and of
  an image registry login are one filterable list (`ui.scope_select`, scope mode, over
  `scope_options_service.options_for(user, 'token')`): each Project sits under its own Product, a ticked Product greys its
  Projects ("covered via ..."), and a Project with no Product is listed without a heading. This replaces the
  `token-scope-picker` work (the Projects list that followed the Products, `initTokenScopeFollow`, the "Projects of
  other Products" fold). The posted names (`portfolio_ids`, `project_ids`, `binding_product`, `binding_project`) and the
  create route's refusals are unchanged; the create route now also asks `require_offered` for every posted id (403).
  A Project a ticked Product covers is no longer posted from the registry form, so saving drops its own binding row (the
  Product row covers it). On Configuration > Prioritization engines > Edit, the Products and Projects lists are the same
  control and the save asks `require_offered` (SELECTOR-STD-01 finding 1): a non-numeric or unknown id was a 500 (no audit
  row), now it is a 404 before anything is written; one id sent twice is one assignment. `SCOPE_PICKERS` registers the six
  pickers. `_api_token_scope_picker.html` stays only for the Retroactive actions page (Project and Environment lists, which
  `scope_select` has no mode for yet). No migration. No What's new entry (administrator pages).
- **The Project filter of Findings, Triage and My queue is the shared selector (SELECTOR-STD-01 part 4).** The three tabs draw it with `ui.scope_select` (`project` mode, `filter` kind: "All Projects" first, never required, no auto-pick), fed by `scope_options_service.options_for` through one reader, `workbench_project_options`, each the decision that already narrows the tab's query: Findings offers the Projects the person holds a grant on (`read_finding_filters` lists nothing for any other `product_id`; administrator, security administrator and manager read every Project), Triage the Projects the person maintains or owns (an administrator every Project, a manager none), My queue the Projects the person is assigned to. Before, Findings offered every Project although a Project without a grant listed nothing; Triage and My queue were already narrowed by their routes and now share the one rule. The filter never offers a Project the tab cannot list, and a link to a Project outside the tab's scope still lists nothing. The field stays `product_id`, so saved links keep working; the three pickers are registered in `SCOPE_PICKERS`. `options_for` gained the `assigned` action (My queue's scope); `granted_project_scope` and `project_scope_at_level` read the request's kept grant map, so the tabs cost no extra statement. No migration. What's new entry under 0.9.1 for po and user.
- **The finding page of a never-closing scanner says whether the stream's latest scan reported it (DAST-17).** For
  Burp, Nuclei and every other scanner whose uploads never close old findings (`closing_capability` is
  `NEVER_CLOSES`: also Trufflehog, custom parsers and parsers that do not describe a finished run), an open finding
  with at least one import after the one that first saw it shows "Last scan of this stream: <date>. This finding was
  not reported in it." or "... was reported again.", so a person can close it with evidence. The latest import of the
  stream is read branch-independently and skips imports that were not the scanner's format or did not finish; the
  answer comes from the observation ledger (`n_finding_observation`), two queries per page, no migration. Nothing is
  shown for scanners that close by themselves, for a finding that is not open, or before a later import exists.
  What's new entry under 0.9.1.
- **DAST routing says what happens with no rule, and what a rule would move (DAST-12).** On the Rules tab, a Product
  with no enabled rule (none yet, or every rule disabled) now reads: every DAST finding of this Product stays in the
  Project it is uploaded to, and unmatched URLs are marked unrouted once the first rule exists. Each row of the
  Unrouted tab has a **Closed** count: the findings under that path that are not robust-active (inactive, mitigated,
  false positive, duplicate, out of scope or risk accepted) and that no enabled rule matches, which a rule moves with
  the open ones. It is one grouped query (`unrouted_closed_counts`), counted per host and path through the one URL
  normaliser. No migration.
- **A web-scan finding keeps the request and the response (DAST-10).** Burp (base64 `<request>`/`<response>`, decoded as
  text), Nuclei (`request`, `response`) and GitLab DAST (`evidence.request`/`evidence.response`, written as a request
  line, `Name: value` headers and the body; left out when it has neither header nor body) store them as
  `dast_evidence.request` and `.response`. ZAP's XML has none and is unchanged. The text is decoded with replacement,
  stripped of control characters, masked by the DAST-11 mask (head and body masked apart, so a form body's first
  `password=` pair is caught too) and only then cut to 8 000 characters including a `[truncated]` marker, headers first,
  so a cut never leaves half a secret. They are evidence only: no uid, hash input or title reads them
  (`tests/parser_identity_lock.py` is unchanged). The finding page shows a closed "Request / Response" block beside
  Attack and Evidence, as escaped preformatted text with no link. An issue body still carries neither text; it gains one
  line, `Request: <METHOD> <path>` (no query), for a finding with a stored request. A reimport rewrites the evidence, so
  an older finding gets its request and response at its next scan. New: `services/parsers/dast_exchange.py`.
- **A DAST finding's issue body carries its evidence (DAST-09).** GitLab, GitHub, Jira (Cloud and Data Center) and
  Azure Boards get a "DAST evidence" section after the description: method, URL without query, parameter, attack and
  evidence (500 characters each), confidence, and for a site-wide ZAP finding the affected URL count with the first
  five URLs. It is one code block (`codeBlock`, `{noformat}`, fenced, `<pre>`), so scanner text is never markup and no
  address in it is a link. Request and response headers are not copied. The Source line of a DAST finding drops the
  query too. A body without DAST evidence is unchanged byte for byte. The evidence goes through the DAST-11 mask when
  the body is built, so a finding stored before DAST-11 shows no secret in its issue either.
- **Secrets in DAST evidence are masked when the report is parsed (DAST-11).** The ZAP, Burp, Nuclei, GitLab DAST,
  Nessus and OpenVAS parsers replace the value of an `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`,
  `X-Api-Key`, `X-Auth-Token` (and similar) header, a `Bearer` or `Basic` token, the value of a query, form or path
  parameter named like a secret (`token`, `access_token`, `api_key`, `password`, `secret`, `session`, `sid`, `jwt`,
  `code`, ...), any JWT-shaped string, a published token prefix (GitLab, GitHub, AWS and others) and the login in
  `scheme://user:password@host` with `[masked]`, in `dast_evidence`, the description, the steps to reproduce and the
  finding's location. The name, the path and a cookie's attributes stay, so a reader still sees which header or
  parameter was involved. No finding's identity moves: the identity is built from the raw report before the mask.
  Findings already stored keep what they hold; a reimport rewrites the evidence masked. The evidence is kept for the
  finding's life. The two ZAP fixtures whose URLs carry a `password=` or `otuToken=` value changed in the identity
  lock (`file_path` rows only) and their golden summaries.
- **SELECTOR-STD-01 part 1: one Product / Project / Environment selector, no page uses it yet (internal).** The macro
  `ui.scope_select` (`partials/components.html`) draws the ids of a `ScopeOptions` and nothing else in the modes
  `product`, `project`, `environment`, `target` (Product > Project > Environment) and `scope` (many Products and
  Projects, a ticked Product greys its Projects as "covered via <Product>"), as a filter (All first, never requires)
  or an action (placeholder, required, empty state instead of an empty control). `initScopeSelect` (`secops.js`)
  narrows the native selects it renders, turns a control of 8 options or more into the combobox (`initCombobox`),
  and above `SCOPE_EMBED_LIMIT = 300` options asks the new `GET /scope/options` (the signed-in person's own
  `options_for` set, at most 50 rows, an unknown action is a 404, anonymous is refused). Without JavaScript every
  mode is a native select or a checkbox list posting the fixed field names. Pages move over in parts P2 to P10 of
  SELECTOR-STD-01.
- **ZAP findings get a stable identity, site-wide header alerts are one finding per host, and "ZAP is Out of Date"
  is no longer a finding (DAST-08 + DAST-19). Identity change: it affects data already stored.**
  - The ZAP parser reads the report as a stream through `iter_xml`, in one pass. Malformed XML is a 400 with a
    reason, not a 500.
  - The identity is `alert key | URL without query | METHOD | param`. The alert key is ZAP's `alertRef` or
    `pluginid`; it was the alert name. The URL keeps its path, with scheme and host lower-cased and the default port
    dropped; it was the full URI with its query. A changed `?_=`, `?sid=` or cache buster is now the same finding.
    The hash is the uid alone. `file_path` and the evidence keep the full URI.
  - Header-policy alerts are one finding per alert, host and parameter, filed at the host root: CSP, Spectre site
    isolation, anti-clickjacking, HSTS, X-Content-Type-Options, cache-control, content cacheability, `Server` and
    `X-Powered-By` leaks and the other `ZAP_SITE_WIDE_PLUGINS`. The affected URLs are listed in the description and
    in `dast_evidence.urls` (at most 50, with `url_count`). DAST routing sends the finding where the host's `/` rule
    points. A routed target closes it when the scan visited any of its URLs. Per-request alerts stay one per URL.
  - Alerts about ZAP itself (`ZAP_META_PLUGINS`: 10116 "ZAP is Out of Date") are left out. The import diagnostics
    say how many.
  - ZAP's confidence is kept in `dast_evidence.confidence` and shown on the finding page. References are stored as
    one URL per line instead of ZAP's `<p>` HTML, so the References card shows them as links.
  - **Effect on existing data:** the next ZAP import of each stream opens every finding once under its new uid. With
    `close_old_findings=true` (a baseline upload sends it) it also closes the old-identity rows as not
    seen. Test 11241 (38 findings) should end at about 7 open. The 12 Spectre rows become 1 finding if they are one
    `alertRef`, 3 if they span COEP/COOP/CORP. With `close_old_findings=false`, or a report that may not close, the
    old rows stay open beside the new ones until an import that may close. Nothing is relocated, so notes, false
    positive and risk decisions on the old rows do not carry over. No migration.

- Admin API token form: once a Product is chosen, its Projects show as covered ("via <Product>", ticked, not counted
  or posted) and the Projects of other Products move into a collapsed group; the server drops a posted Project whose
  Product is also posted; a note explains that with "All projects" the pickers only matter for scan and scan_logs.
- Admin API token creation no longer puts the new token in a flash (it sat in the session cookie and the message showed
  twice): the token appears once, on a `no-store` page, with no redirect. The manual scan pages no longer render their
  flash messages a second time either.
- Delete a scan (DAST-06): on the project page, the Detailed Import History has a "Delete scan" link on each upload
  (maintainer or owner of the Project, `admin`, `sec_admin`; `project.delete_scan`). A preview counts the findings the
  scan first reported (open, with an issue link, under a risk acceptance) and says what the stream shows afterwards;
  a scan with an open issue link or a risk acceptance in force names them and needs a second confirmation. The
  deletion is `finding_deletion_service.delete_tests` (the statements an Environment delete runs for its tests, now
  shared as `_delete_test_rows`; it also clears a manual scan report's and a scan report's pointer to the deleted
  import), under the stream lock, with its `delete_test` audit row in the same transaction. Works for every scanner. A
  DAST-02 move of its findings can no longer be undone, as after any scan deletion. No migration.
### Fixed
- **An auto-triage job no longer says succeeded about a review that does not exist (AI-MISSING-ROWS-01).** A finding
  with neither a source line nor package metadata (a DAST result such as a ZAP alert, or a bare manifest identifier)
  had its pending review row deleted while its job was filed as `succeeded` with that row's id (seen on three findings), and the finding page said "Not yet reviewed". Such a finding is not AI-reviewable:
  its row is now kept as `not_applicable` with the reason, the job ends `manual_review` with the same reason, both in
  one commit, and the finding page says why. A job whose own review row is gone for any other reason is filed for
  manual review, never as succeeded. Plan: AI-REVIEW-MISSING-ROWS. Tests:
  `tests/test_ai_review_missing_rows.py`, `tests/test_ai_review_service.py`. One new msgid; its Turkish waits for
  `scripts/i18n.sh`.

- Move a whole scan to another Project of the same Product, without a rule (DAST-07, migration 264): in a Project's
  import history, **Move** previews and moves every finding of the scan (any scanner) with its notes, decisions, risk
  acceptances and issue links into the chosen Project and Environment, undoable until either side is scanned again;
  the right is maintainer on both Projects. The move is DAST-02's (`n_dast_route_move.kind` is `scan`, no rule).
- Internal (SELECTOR-STD-01 P0): `services/scope_options_service.py` answers which Products, Projects and Environments a
  person may pick for an action (view, scan, manage, grant, token) from the decision that already governs the write,
  with `require_offered` for the POST and a registry of pickers held to it by `tests/test_scope_pickers_option_sets.py`.
  No page changes yet.

## [0.9.0] - 2026-10-25

- Profile page: your account, the Products, Projects and teams you have access to, a button to the account console
  for your password and two-step verification, and your language, hint and report e-mail settings (My preferences
  moved here).
- Self-service API tokens, behind a switch (off by default): product owners create tokens for their Products and
  Project developers for their Projects (read, import, gate and scan; at most 365 days, at most five each, e-mails
  14 days and 1 day before expiry; a token stops when its creator loses that access). Every token can now have an
  expiry (migration 262).
- Product names are unique regardless of letter case; an upload that names "Northwind" lands in "northwind"
  (migration 263).
- The scheduler runs only in its own pod; the web pods run none.

- Deploy (SCHED-SPREAD-01 part 3): the web pods set `DISABLE_SCHEDULER=1` (inline env in the Helm values); the
  scheduler pod is the only process that takes the scheduler lock. It has held it since the 0.8.29 rollout.

- PROFILE-01: a Profile page for every signed-in person (`/profile/`, the person button at the bottom of the sidebar,
  release 0.9.0). Account (read-only: name, e-mail, role, the Products, Projects and teams you hold access on, capped
  with "and N more"), Sign-in and security (one button to the Keycloak account console of the app's realm for password,
  two-step verification and sessions; no identity field on our page), and the language, report e-mail and hint settings
  that moved here from My preferences, plus a marked place for API tokens. `/preferences/` redirects to the page and its
  POST endpoints keep their URLs and return there. No migration.
- A Product's name is now unique regardless of letter case (PRODUCT-NAME-CI-01, migration 263: a unique index on
  `lower(name)`). Creating or renaming a Product to a name another Product already has in other capitalisation is
  refused on the Products pages, in New Product, in the repository discovery wizard and in onboarding, naming the
  existing Product as spelled; the imports (v2, v3 and DAST route sources) resolve a Product name ignoring case, so a
  pipeline that sends "Northwind" lands in "northwind" instead of creating a second Product. The "different capitalisation"
  warning is gone, as the case twin it warned about can no longer be made. If case twins exist when the migration runs
  it logs their names and ids and tries again on the next boot, without blocking the start.
- TOK-SELF-01: self-service API tokens behind `SELF_SERVICE_TOKENS_ENABLED` (off by default; admin edits it on the API
  tokens page). On, a po creates tokens for the Products it holds a grant on (a Product row) and a developer,
  maintainer or owner of a Project for that Project (a Project row), under "My API tokens" (`templates/partials/my_tokens.html`,
  routes in `routes/my_tokens.py`) and with the CI wizard's "Create token". Such a token carries only read, import,
  gate and scan, must expire within 365 days, and a person holds at most 5 active ones; `resolve_api_token` accepts it
  only while its creator is active and keeps the role and grant (one SELECT per use; a refusal is logged and audited at
  most once an hour per token). Every token may now expire (an expired token is refused like a revoked one; the admin
  form takes an optional number of days), and the API tokens page shows the expiry and a Self-service marker. A daily
  job (`api_token_expiry_notice`, 08:40) mails the creator 14 days and 1 day before expiry, each once. Migration 262
  (`262_api_token_self_service`): `api_token.expires_at`, `self_service`, `created_by_user_id`, `expiry_notice_days`.

Earlier versions were released before the project was published and are not listed here.
