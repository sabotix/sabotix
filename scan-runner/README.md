# SecOps scan-runner image

This directory is the build context for the Kubernetes manual-scan runner. It
implements the three commands consumed by `services/k8s_scan_job_service.py`:
`checkout`, `run-scanner` and `upload-report`, and three more that no scan Job runs:
`content-index`, `depcheck-update` and `scanner-data-update` (sections below).

The contract between them: `run-scanner` runs one scanner and records its
outcome in the shared workspace, the scanner's exit code in `<report>.exit-code`
and a metadata file (scanner version, rule and database versions, and for a
failed scanner `error_tail`, the last 300 characters of its stderr, redacted),
then **exits 0 whatever the scanner did**, so the pod goes on to the next
scanner and to `upload-report`. Until 2026-10-01 it exited with the scanner's
own code, which ended the pod before the uploader ran: the dashboard learned
nothing but the Job's "backoff limit" condition. `upload-report` posts each
report with those values (`exit_code`, `scanner_version`, `ruleset_version`,
`db_version`, `scanner_error`), and an empty file when the scanner wrote no
report; the dashboard then fails that task with what the exit code means and
the scanner's last output. Only the scanner's stderr is ever captured:
`checkout` and `upload-report` hold credentials, and their output is not.

Trivy's `WARN [pom] Dependency version cannot be determined` line (a Maven version from a parent POM or a BOM that
`--offline-scan` cannot read; the report is valid but lacks those dependencies and their subtrees, and Trivy exits 0) is
counted over the whole stderr, not only its tail. The count travels as the task meta `maven_versions_unresolved` and
the upload's `maven_versions_unresolved` field, never the log text. The dashboard keeps the task delivered, shows it
under a warning chip with a fixed "Incomplete scan" note and the count, and imports the report as usual (INT-09-MVN-C).

For a Trivy filesystem scan with that warning, and only when the Job has a local Maven repository (`$HOME/.m2/repository`,
the scanner database volume's `maven` link in feed mode), `run-scanner` also reads the scanned `pom.xml` files and lists
the parent POMs and imported BOMs the repository does not hold (INT-09-MVN-SEEDS): `maven_missing_parents` (at most 20
`groupId:artifactId:version` labels, a JSON list in the task meta and in the upload form) and `maven_missing_parents_total`
(how many there were in all, a number). The walk is bounded (200 files, 12 levels, no symlink, no hidden, `target`,
`node_modules` or `build` directory), refuses DTDs and entities with `scanner_data_update.parse_pom`, looks at the first
level only (the updater fetches a seed's whole chain itself) and never changes the scan's exit code or report. Neither key
is written when nothing is missing, when there is no repository, or for `Trivy Image`. A coordinate from the repository is
text for a person to review: it is never a request, a shell argument or a cluster write.

The scanner versions are pinned in `Dockerfile` and should be advanced only by
an intentional image rebuild. As of 2026-12-11 the defaults are Trivy 0.77.0,
Semgrep 1.177.0, OSV-Scanner 2.6.0, Syft 1.52.0, OWASP Dependency-Check
12.2.2, (SCANCFG-01 phase 3) Gitleaks 8.30.1 and (MS-GRYPE-01) Grype 0.122.1. Verify upstream release and security status before promotion. Each
version is followed by the SHA-256 of the file the build downloads for it, and
the build stops when a download does not match (SEC-02); a version therefore
changes only together with its digest, see "Bumping a scanner version" below.
The base image is pinned by the digest of its multi-arch index, and Semgrep's
Python dependencies by a hash lock that pip must match
(`semgrep-requirements.txt`, SEC-02b); see "Bumping a scanner version" and
"Bumping the base image" below.

The image also carries open-licensed (MIT) Semgrep rules in
`/opt/scan-runner/rules/bundled` (AIR-08), copied from `rules/bundled/` with
each set's `LICENSE` and `SOURCE`. Refresh them only with
`python scan-runner/update-bundled-rules.py` (pinned commits and checksums);
the build downloads nothing and fails on a rule Semgrep cannot load. See
`docs/semgrep-rules.md`.

Build locally (linux/amd64 or linux/arm64: every scanner is pinned by the SHA-256 of its file for each of the two
architectures, and the build stops on any other platform; RUNNER-ARM64-01):

```bash
docker buildx build --platform linux/amd64 \
  -t registry.example.com/scan-runner:2026.09.22 \
  --load .
```

Production builds and runs `linux/amd64` only; the images the clusters pull are amd64. `linux/arm64` exists so that the
Docker Compose installation starts on an arm64 machine (an Apple-silicon laptop, an arm64 VM) without emulation: build
with `--platform linux/arm64` (or with no `--platform` on an arm64 machine, which builds the machine's own platform;
`deploy/compose/build.compose.yml` names none). Building the other architecture than the machine's own still works, under
qemu emulation, and takes noticeably longer. On a Linux host register the emulator once (`docker run --privileged --rm
tonistiigi/binfmt --install amd64`, or `arm64`) and make sure the buildx plugin is
there (`docker buildx version`; Debian and Ubuntu package it as `docker-buildx`). Docker Desktop has both. A release
candidate built this way, before it is pushed, is checked in plain containers without
Kubernetes: `checkout` (anonymous, with an empty token file, with a token), `run-scanner`, `upload-report` against a
throwaway HTTP receiver, `content-index` and `checkout --help`.
Copy the build context to a remote host without macOS metadata files (`COPYFILE_DISABLE=1 tar --no-xattrs
--exclude='._*'`): an AppleDouble `._*` file under `rules/bundled/` makes the build's Semgrep rule check fail with a
`UnicodeDecodeError`.

Publish after signing in to your registry:

```bash
docker login
docker push registry.example.com/scan-runner:2026.09.22
```

Publish to the deployment registry, then record the registry manifest digest in
`MANUAL_SCAN_AGENT_IMAGE_DIGEST`. A local image ID or a mutable tag is not an
acceptable production pin.

The uploader uses the callback's multipart contract and is intentionally small.
Before production promotion, run the real callback/retry E2E acceptance in
SCANS-07. Checksum verification of the downloaded scanner files is in place
since SEC-02.

## The runner agent: `register`, `run`, `reset-token` (RUNNER-01 part 2.1)

These three commands are the pull runner: a long-running process that asks the
dashboard for scan jobs, like a GitLab Runner. The code is the package
`runner_agent/` next to `runner.py` (standard library only). `runner.py` imports
it only for these three commands, so `checkout`, `run-scanner` and
`upload-report` work as before without it. The `in-process` executor (part
2.2) is described in the next section. The `kubernetes` executor runs each scan as a Job in the cluster (part 4).

- `register --url <dashboard> --token-file <file> [--executor in-process]
  [--name <name>] [--config /etc/scan-runner/config.toml]` checks the token an
  admin created (`POST /api/runner/v1/runners/verify`), then writes
  `config.toml` with mode 0600 and `.runner_system_id` next to it. `--token
  <token>` also works but shows the token in the process list. `http://` is
  accepted only for localhost or a Compose service name, with
  `--allow-insecure-url`. `--tls-ca-file` (or `REQUESTS_CA_BUNDLE`) names a
  CA bundle.
- `run [--config <path>]` reads `config.toml`. When that file does not exist
  and `SCAN_RUNNER_URL` and `SCAN_RUNNER_TOKEN_FILE` are set, it runs from the
  environment instead (the Compose shortcut; optional `SCAN_RUNNER_EXECUTOR`,
  `SCAN_RUNNER_ALLOW_INSECURE_URL=true`). The token always comes from a file.
  `SCAN_RUNNER_TOKEN` is not read, because `checkout` uses that name for the
  clone credential.
- `reset-token [--config <path>]` asks for a new token and writes it where the
  current one came from (`config.toml` or the token file). The old token stops
  working at once.

How `run` behaves:
- It polls `jobs/request` every `check_interval` seconds (default 3, from 1 to
  60), with each wait cut by up to 20% at random. After a 5xx, a 429 or a
  connection error it waits twice as long each time, up to 60 seconds. After a
  409 (another runner won the lease) it asks again at once, up to three
  times.
- It runs one job at a time: `PUT state=running` first, then the log per stage
  (`PATCH .../trace?stage=`, chunks of whole lines of at most 64 KiB, at most
  `output_limit` KiB per stage, 4096 by default and at most). It sends
  `PUT state=running` when a stage record changes, and at least every
  `keepalive` seconds. Each log line is masked before it is sent: first the
  job's own secrets, then the patterns of `redact()`.
- `Job-Status: canceling` stops the job, and the runner reports `cancelled`.
  A 403 on a job call stops the job, and nothing more is reported for it.
- On SIGTERM, SIGQUIT or SIGINT it asks for no new job, finishes the current
  one and exits 0. A second signal cancels the current job and reports
  `failed` with `runner_shutdown`.
- A 403 at start-up exits 3. A 403 while polling makes the runner read the
  token file again and wait 60 seconds.
- Exit codes: 0 stopped, 1 dashboard unreachable or an unexpected answer
  (`register`, `reset-token`), 2 bad configuration, 3 token refused.

No output, log line or error message of these commands contains a token.
Every wire detail (paths, headers, status codes, field names, the contract
number) is in `runner_agent/protocol.py`.

## The `in-process` executor (RUNNER-01 part 2.2)

`runner_agent/executors/in_process.py` runs a job's steps as child processes
of the runner, inside its container: the executor of a Docker Compose
installation, with no Docker socket and no cluster. One runner process runs
one job; more runners are more containers.

- Only `checkout`, `run-scanner` and `upload-report` run, from the image's
  `/opt/scan-runner/`. Any other command, a working directory or a binding
  outside `/workspace` and `/tmp`, a scanner database sub-path other than the
  five the Job path mounts, a ZAP or build image, job files, a DAST job, or a
  credential named by a step it does not belong to is refused with
  `runner_refused` before anything runs.
- The arguments are run exactly as the dashboard wrote them, so a finding keeps
  the file path it has on the Kubernetes Job path. The one exception is the
  upload step's `--callback-base`: the runner writes its own dashboard address
  there. `/workspace` and `/tmp` are the job's work directories and must be
  mounts of their own (tmpfs); they are emptied before and after every job. A
  scanner database binding is a symbolic link from the path the step reads to
  `data_dir` (`scanner_data = "volume"` or `"cache"`); with `"none"` the
  scanners download their databases as they do without the volume.
- Each step gets an empty environment plus `PATH`, the locale, the scanner
  version variables, the proxy and CA variables of the runner,
  `PYTHONNOUSERSITE=1` and the step's own `env` from the job. The clone token
  is passed to `checkout` alone, in `RUNNER_CLONE_TOKEN`, and the job token to
  `upload-report` alone, in `RUNNER_CALLBACK_TOKEN`; both commands read the
  variable before the file their flag names (the Job path still uses the
  files). Neither token is written to a file or put on a command line. A
  step-only credential (a registry login) is written 0400 to the directory the
  step reads it from, just before the step, and removed after it.
- After every step every process of the job is ended (SIGTERM, 10 seconds,
  then SIGKILL) and the runner checks that none is left before the next step
  starts, so no scanner process is alive while the checkout or the upload
  holds its token. If a process cannot be ended, the job fails with
  `executor_error` and the runner takes no new job and exits (Compose restarts
  it). At start-up the runner removes what an earlier process left behind.

What it isolates: started as root with the capabilities SETUID, SETGID, KILL,
CHOWN and DAC_OVERRIDE, the runner runs every step as the scanner user 65532
with no capabilities and no extra groups (`isolation: uid`). A compromised
scanner then cannot read the runner's `config.toml`, its memory or the job's
tokens, and leaves nothing behind for the next job. What it does not isolate:
the steps share the runner's kernel, container and network; this is not the
isolation of a pod. For repositories of teams that do not trust each other,
use the `kubernetes` executor.

`isolation: none`: when the runner cannot start a process as the scanner user
(not root, or the capabilities are missing), the steps run as the runner's own
user and the runner reports `isolation: none`. The separation in time still
holds, but a compromised scanner can read everything the runner can, including
its token.

## The Compose fragment and `flask scan-runner create` (RUNNER-01 part 2.3)

`deploy/compose/runner.compose.yml` runs the agent in Docker Compose, with the `in-process` executor. It has two services:

- `runner-init` runs once, in the application image (not this one): `flask --app app scan-runner create --name <name>
  [--tag <tag> ...] --token-file /run/runner-secrets/token`. The command creates an instance runner (there is no scope
  option), with the audit actor `scan_runner_bootstrap`, and writes its token to the file, mode 0600, atomically. It never
  prints the token. Run again, it does nothing when the runner exists and the file holds its token; when the runner exists
  and the file is missing, empty or holds another token, it gives that runner a new token (audit action
  `scan_runner_token_reset`) and writes the file. Two runners with the same name: it does nothing if the file holds the
  token of one of them, otherwise it stops with an error and changes nothing. Exit codes: 0 done, 1 refused, 3 unexpected
  failure (a correlation ID; the log has the details).
- `runner` runs `run` from this image as root with `cap_drop: ALL` and five capabilities (`SETUID`, `SETGID`, `KILL`, `CHOWN`,
  `DAC_OVERRIDE`), `no-new-privileges`, a read-only root file system, `/workspace` and `/tmp` on tmpfs and a 4 GiB memory
  limit. It reads the token from the same volume (`runner-secrets`, read-only) through `SCAN_RUNNER_TOKEN_FILE`; no
  variable carries the token. The fragment says at its top what the including file must provide (the images, the
  database settings for `runner-init`, a `web` service).

The image takes `--build-arg IMAGE_RELEASE=<application version>` and `--build-arg IMAGE_REVISION=<commit>`; they become
`SCAN_RUNNER_VERSION` and `SCAN_RUNNER_REVISION`, which the agent reports to the dashboard (`unknown` when not given).
`deploy/compose/build.compose.yml` passes `IMAGE_RELEASE`. `--build-arg IMAGE_SOURCE=<address of the source repository>`
fills the label `org.opencontainers.image.source` (empty when not given); `org.opencontainers.image.licenses` is fixed. The
whole `notices/` directory is copied to `/opt/scan-runner/`: the two generated notices, and in the published source tree
the product's `LICENSE` and `NOTICE` as well. The
image's default user, `ENTRYPOINT` and every other subcommand are as before: a Kubernetes scan Job is not affected.

## `content-index`: the file lists for the content check (ADV-15)

`runner.py content-index` writes the `content_index` upload of the import API (v3, docs/import-api-v3.md, "Content
index"): the file lists of the artifacts a scan report names, read from the build's own caches, so the advisory
content check can compare a flagged artifact without internet access. It is the image's entrypoint, so
`docker run <image> content-index ...` runs it. Standard library only; the Dockerfile needs nothing for it.

```bash
runner.py content-index --report trivy.json --output content-index.jsonl.gz
```

It runs where the build cache is, which is not the manual-scan pod: that pod checks the source out and scans it
without building, so it has no `.m2` or `node_modules` and sends no index (build scans and image scans, manual-scan
phase 07, will run it and send the file with the callback's `report_kind='content_index'`). In CI the generated
pipelines run it as an optional step when the generator is given the runner image (`generate(runner_image=...)`,
services/ci_content_index.py): from the job that built the application, after its scan.

- **Input**: a JSON report of a software-composition scanner. Detected from its shape, or named with `--format`:
  `trivy`, `osv`, `grype`, `dependency-check`, `cyclonedx` (JSON; the XML BOM is not read), `gitlab` (Dependency
  Scanning), `pip-audit` (also its older list), `npm-audit`. Only packages the report names **with a vulnerability**
  and only Maven, PyPI and npm are looked up; anything else is ignored.
- **Where it looks**, per package, first hit wins:
  - the path the report gives (Trivy `PkgPath`, Grype location, Dependency-Check `filePath`), when it is that
    artifact's own file: a jar named `<artifact>-<version>.jar`, a `<name>-<version>.dist-info` with a `RECORD`, a
    directory whose `package.json` names the package. Trivy names the outer jar for a package inside a fat jar
    (`app.jar/BOOT-INF/lib/x.jar`); that is not a file, so the caches answer, and the outer jar's list is never taken
    for the package's. Spring Boot nested jars are phase 07's;
  - **Maven**: `~/.m2/repository/<group as dirs>/<artifact>/<version>/<artifact>-<version>.jar`
    (`--m2-repository`, `$SECOPS_M2_REPOSITORY`);
  - **Gradle**: `~/.gradle/caches/modules-2/files-2.1/<group>/<artifact>/<version>/*/<artifact>-<version>.jar`
    (`--gradle-cache`, `$SECOPS_GRADLE_CACHE`, `$GRADLE_USER_HOME`). Two different jars of one version in the cache
    answer for neither; a sources jar is never taken;
  - **PyPI**: the installed package's `<name>-<version>.dist-info/RECORD`, in the directories of `--site-packages`
    (repeatable, `$SECOPS_SITE_PACKAGES`), else a virtualenv, `~/.local` and any `site-packages` under `--root`;
  - **npm**: the files of `node_modules/<name>/` (`--node-modules`, default `<root>/node_modules`), when its
    `package.json` names the package at the reported version. A nested `node_modules` is read **only for the
    package's own `bundleDependencies`** (K7): a package the installer nested because it could not be deduplicated is
    not in the tarball and would read as bundled. A bundled dependency's own `bundleDependencies` are followed.
    Entries are written as the tarball lists them, under `package/`.
- **Output**: JSON Lines, one artifact version a line (`ecosystem`, `package`, `version`, `sha256` for a jar,
  `entries` = the archive's raw file names), gzipped when `--output` ends in `.gz`. The same machine gives the same
  bytes (no time in the gzip header, fixed order), so a retried upload is an idempotent replay.
- **No file when nothing was found**, and exit 0: a pipeline uploads the index only when the file exists. A package that
  is not found has no line, never an empty one (an empty list is not evidence). The summary and the names that were
  not found go to stderr. A report that cannot be read exits 2.
- **The server's limits** hold here too, so one oversized artifact is left out (and named on stderr) instead of
  getting the whole file refused: 5,000 artifacts, 200,000 file names each, 32 MiB a line, 512 MiB in all. The tests
  hold these numbers equal to `services/scan_content_index_service.py`.

Changing `runner.py` changes the image: the subcommand reaches a pipeline only after the image is rebuilt and
published (see "Bumping a scanner version" for the rebuild; no scanner changes).

## `depcheck-update`: Dependency-Check's database from the intel feed (INT-09 part 9, P9-3)

`runner.py depcheck-update` (also `/opt/scan-runner/update-depcheck`) builds Dependency-Check's CVE database **once**, on
the scanner database volume, from the files the intel feed put in `<volume>/depcheck/feed/`
(`export_scanner_db.py --depcheck`, vendored under `vendor/scripts/intel_feed/`; `docs/intel-feed-format.md` section 15). Scans then only read
`<volume>/depcheck/data` with `--noupdate`; the licence key and the network never reach a scan pod. It is meant for an
installation-owned CronJob that runs after the export (INT-09 part 9, P9-5)
with the volume mounted **writable at `/db`** and no egress at all.

```bash
update-depcheck [--volume /db] [--java-opts=-Xmx4g] [--timeout SECONDS] [--rebuild]
```

- **Reads:** `depcheck/feed/nvdcve-2.0-<year>.json.gz` (2002 to the newest, no gap) and `.meta`, the `modified` pair,
  `cache.properties` (`prefix=nvdcve-2.0-`), `known_exploited_vulnerabilities.json`, `jsrepository.json`,
  `publishedSuppressions.xml`, and `feed-manifest.json` (required: `{"schema": 1, "sequence": N, "kind", "snapshot_sequence",
  "as_of", "files": {name: sha256}}`, which `export_scanner_db.py --depcheck` writes last). Every file the updater reads
  must be listed in it with the digest it has, so the KEV, RetireJS and suppressions files, which no `.meta` covers, are
  the package's; its `sequence` is recorded as `feed_sequence` (there is no flag or variable for it any more).
- **Writes:** `depcheck/data/` (Dependency-Check's `--data`: `odc.mv.db`, `jsrepository.json`, `publishedSuppressions.xml`
  and their `.properties`) and `depcheck/data/updated.json`: `schema`, `dc_version`, `built_at`, `nvd_as_of` (the feed's
  `cache.properties` `lastModifiedDate`), `kev_catalog`, `retirejs_sha256`, `suppressions_sha256`, `feed_sequence` and
  `checksums` (SHA-256 of every feed file used, as stored). Scratch space is `depcheck/work/` and `depcheck/data.new/`,
  both removed on every exit; `depcheck/data.old/` keeps the previous database for one run; `depcheck/.update.lock`
  stops two runs on one volume.
- **Refuses (exit 2, Dependency-Check is not started):** the Dependency-Check in the image is not
  `DEPCHECK_PINNED_VERSION` (12.2.2, tied to the Dockerfile by a test) or differs from `DEPENDENCY_CHECK_VERSION`; a NVD
  file fails its own `.meta` (packed size, unpacked size, SHA-256) or is not a complete gzip file; `cache.properties` is
  wrong (it is read as Java reads it: printable ASCII and line ends only, our keys once each, whole-second UTC times
  between 2002 and tomorrow that agree with each other and with the `.meta` files, every year from 2002 to the newest
  and no year to come); the KEV, RetireJS or suppressions file is missing or is not what it is (the XML must be UTF-8
  with no byte order mark or NUL and have no document type or entity; deeply nested JSON is a refusal);
  `feed-manifest.json` is missing, or lists a file wrongly or not at all, or a file the updater reads is not in it; the volume has no
  `depcheck/feed`, is not writable (a real file is written to test it), or its path has whitespace or the word
  `modified` (Dependency-Check treats such an address as NVD's modified file); another run holds the lock; a Java
  option is not a memory option.
- **Fails (exit 1, the database in use is unchanged):** Dependency-Check exits non-zero, runs over `--timeout`
  (default 6 hours), or prints a line naming an `http(s)` address (only the two help links of its scan banner are let
  through); the new database has no `odc.mv.db`, or its RetireJS/suppressions files are not the feed's; or a
  `--noupdate` scan of one harmless file with the new database reports another engine than the installed one or an
  NVD date other than the feed's.
- **Never contacts the network:** the command line has only `file:///` addresses and no proxy or credential option
  (`_assert_no_network` checks it before every start); the child gets a scrubbed environment (`PATH`, a private `HOME`
  and temporary directory on the volume, memory options for Java), so a pod's `HTTPS_PROXY` or `JAVA_TOOL_OPTIONS`
  never reaches the JVM; Central, OSS Index, npm/Yarn/pnpm audit and the version check are off; a property file sets
  `kev.check.validforhours=0` (Dependency-Check otherwise skips the KEV update within 24 hours of the last one).
- **Swap:** `data.new` becomes `data` in one step (`renameat2` with `RENAME_EXCHANGE`, so a reader never finds `data`
  missing); where the system or file system cannot, the previous `data` is moved to `data.old` first and moved back if
  the second rename fails (a reader that starts in that gap sees no `data`). The first build is a plain rename.
- **Incremental:** when `data` was written by the same Dependency-Check, the new database is built on a copy of it
  (so a daily delta needs only the `modified` file: Dependency-Check loads a yearly file again only when its database is more
  than seven days old and the feed's date for that year is later). The disk therefore holds `data`, `data.new` and
  `data.old` at the peak. A feed with the same checksums as the last build does nothing (exit 0); `--rebuild` ignores
  both and builds from the feed alone.

What was run for real (2026-10-10, Dependency-Check 12.2.2 from its release zip, SHA-256 as in the Dockerfile; **Java 21**,
not the image's 17; a hand-made feed with 25 near-empty NVD files and one CVE-2021-44228 record; inside `unshare -n`, a
network namespace with no route out): `tests/test_int_09_p9_depcheck_updater.py::test_real_dependency_check_*` (they run
when `DEPCHECK_HOME` or `/opt/tools/dependency-check` holds that version and Java is installed, else they skip and say
so) build, rebuild on a changed feed, refuse a tampered one and scan a log4j-core 2.14.1 jar with `--noupdate`: the
finding is CVE-2021-44228 with its KEV entry and the report's NVD date is the feed's.

## `scanner-data-update`: the scanner database volume's one writer (K8S-1, task A1)

`runner.py scanner-data-update` (code in `scanner_data_update.py`) is what the installation's CronJob runs
(a CronJob manifest that runs this command on the runner image; design in
K8S-1). Scan Jobs mount the same volume read-only and download nothing.

```bash
runner.py scanner-data-update --volume=/db --feed-public-key=/etc/scanner-data-updater/feed-key/feed.pub \
    --licence-key-file=/etc/scanner-data-updater/credentials/licence-key [--docker-config-dir=DIR] [--allow-older]
runner.py scanner-data-update --volume=/db --rollback=osv|trivy-db|trivy-java-db|depcheck|maven [--to=<generation id>]
```

- **Settings** come from the environment (the ConfigMap): `FEED_URL`, `UPDATE_OSV` (default 1), `UPDATE_TRIVY` (1),
  `UPDATE_DEPCHECK` (0), `OSV_ECOSYSTEMS`, `KEEP_GENERATIONS` (3, at least 2), `MIN_GENERATION_AGE_HOURS` (48, at least
  2), `STALE_STAGE_HOURS` (6), `FETCH_DEADLINE_MINUTES` (120), `DEPCHECK_JAVA_OPTS`, `REGISTRY_FRONT` (empty: the host of
  `FEED_URL`; a host or an https origin with no path), `REGISTRY_USERNAME` (`licence`), `UPDATE_MAVEN` (1),
  `MAVEN_POM_SEEDS` (empty), `MAVEN_REPOSITORY_URL` (`https://repo.maven.apache.org/maven2/`), `HTTPS_PROXY`/`NO_PROXY`,
  `REQUESTS_CA_BUNDLE`. A value it does not understand refuses the run (exit 2) instead of falling back.
- **Layout:** `osv`, `trivy/db`, `trivy/java-db`, `depcheck` and `maven` are relative symbolic links to `gen/<component>/<id>/`
  (the scan Jobs' `subPath`s are unchanged). A generation is written once and never changed; its `.complete` lists every
  file with its size and SHA-256. Generations are built in `.stage/<run>/`; `.state/status.json` and `history.jsonl`
  record each run and rollback; `.cache/feed/blobs/sha256/` keeps the feed's blobs between runs (a delta's day fetches
  only the delta); `.lock/` and `.trash/` complete it.
- **Steps**, in order, each behind its switch: OSV-Scanner, Trivy DB, Trivy Java DB, Dependency-Check, Maven POMs. A failed step
  leaves its component on the generation it had and the next step still runs; the exit code is 1 when any step failed.
  Trivy: while the signed manifest has no `trivy-db` section the step reports "nothing to do" (the registry front is not
  contacted); with one, see the next item.
- **Trivy's databases (task A2):** the signed `trivy-db` section names two images on the feed's registry front (INT-08) by
  digest (`aquasecurity/trivy-db`, `aquasecurity/trivy-java-db`). Each step pulls its image with the command's own small
  OCI client (no Trivy binary and no flag of it): it signs in at `GET /v2/token` on the front's host with the licence key
  as a Basic credential (user `REGISTRY_USERNAME`) and uses the Bearer token for that repository only; it fetches the image
  manifest by digest and refuses it unless its SHA-256 is the signed digest (nothing in it is read before); the manifest
  must be an OCI image manifest with one layer of the database's media type; the layer is downloaded to the stage and
  checked for the manifest's size and SHA-256 (a blob is never unpacked before that); then exactly `trivy.db` (Java:
  `trivy-java.db`) and `metadata.json` are copied out of it by name (any other member, link, path or empty file refuses it),
  `metadata.json`'s `Version` must be the schema this Trivy reads (2 and 1), and the two files become a generation.
  The same digest is up to date whatever the feed's sequence; a registry image whose `created` is older than the live
  generation's is refused without `--allow-older`; a digest that was rolled back from stays held until the feed names
  another. A token that stops working mid-download is replaced (at most four times a run); a login the front refuses
  (401, 402) ends the run's requests. `--docker-config-dir` is accepted and unused: no `config.json` is written.
- **Maven POM repository (INT-09-MVN-B, owner decision t54):** Trivy's `--offline-scan` reads parents and BOMs only from
  its local Maven repository (no flag or environment variable in Trivy 0.77.0; it reads `$HOME/.m2/repository`,
  verified in `pkg/dependency/parser/java/pom/{parse,settings}.go`). The step fills `maven` with POM files
  only: for each seed in `MAVEN_POM_SEEDS` (a parent or BOM, `groupId:artifactId:version`), its parent chain, the BOMs it
  imports, every artifact its dependencyManagement manages and their compile, runtime and provided dependencies,
  transitively (test and optional are left out; a transitive version is taken as the seed manages it and as declared). It
  asks `MAVEN_REPOSITORY_URL` for each `.pom` and its `.sha1` (GET only, no credential, https, no redirect, one request at a
  time at most every 0.25 s) and keeps a POM only when its SHA-1 matches, it is at most 2 MiB, is UTF-8 (a NUL byte or a
  UTF-16/UTF-32 byte order mark is refused), has no DTD or entity (refused in any encoding by expat's own handlers before
  the tree is built, so nothing is ever expanded) and its root is `<project>`; a property value over 1000 characters is
  dropped (read as not defined) and a `${...}` expansion stops as soon as it would pass 1000 characters; a coordinate that
  is not plain text (an unknown property, a range) never becomes a path or a request. **The `.sha1` comes from the same
  host as the POM: it proves the transfer was not damaged, not who wrote the POM.** TLS is what authenticates the host,
  the content of a POM on Maven Central is written by third parties, and there is no `.asc` signature check. A POM the
  live generation has is hard-linked, not fetched again (where the volume refuses a hard link, EPERM, the POM is copied,
  so every generation holds a full copy and the volume needs room for each generation kept); a 404 is not asked again for
  7 days. Budgets (constants): 12000 requests a run (about 6000 POMs), every one counted (a POM and its `.sha1` are two; a 404, an oversize
  or a refused POM and a retry count too), 1 GiB, the run's deadline; past one the verified part is published and the next
  run goes on. A 429 with a `Retry-After` above 120 s, a 5xx after three attempts, a redirect or a 401/403 stop the step's
  requests and the step reports `failed`: the verified part is published only when it holds at least as many POMs as the
  live generation, otherwise nothing is published and the live link stays. Nothing downloaded and nothing changed:
  `unchanged`. With `UPDATE_MAVEN=0` or no seed the step makes an empty generation once, without a request, so a
  feed-mode scan's `subPath` exists; an empty directory at `maven` (kubelet's, or the one `export_scanner_db.py` makes) is
  replaced, just before the link swap, and only when it is empty. `.secops-maven.json` in the generation lists the seeds
  and what is missing, refused or unusable. **Upgrade note:** a scan Job in feed mode mounts the `maven` subPath
  read-only, and a volume without it (filled by hand, or before the updater ran once) leaves the Trivy container in
  `CreateContainerConfigError` until the Job times out: run the updater once (or `export_scanner_db.py`, which now makes
  an empty `maven/`) before turning feed mode on. **Rollback:** `--rollback=maven` is undone by the next nightly run
  unless `MAVEN_POM_SEEDS` (or `UPDATE_MAVEN=0`) changed: the run builds the seeds' closure again and publishes it. The
  step keeps one parsed model per POM of the closure in memory (not streamed); its peak memory therefore grows with the
  POM count, and the RSS of the 4671-POM fill was not recorded (the draft CronJob's limit is 6Gi, its comment says 2Gi
  suffices only without Dependency-Check and without a large seed set).
- **The feed:** `latest/` and, for a delta, `snapshots/<base>/` are fetched over https only (http only to the local
  machine, for tests), GET only, `Authorization: Bearer <licence key>`, no redirect, three attempts on a transient error,
  blobs resumed (`docs/intel-feed-format.md` section 13). Each manifest is verified with `--feed-public-key` before any
  blob is read; a 401 or 402 stops every further request of the run.
- **Writing:** `vendor/scripts/intel_feed/export_scanner_db.py` runs with `--pub` into the stage (with `--delta` for a delta, and
  `--allow-older` only when given). The stage is seeded with links to the live generation's files, so the export's own
  refusal of a package older than the volume still applies. The finished stage becomes a generation by one rename, and
  the link moves by `os.replace` of a new link. Dependency-Check's database is built by `depcheck-update` on the stage
  (built on the live database, linked in), never on `/db` itself; `depcheck-update` now refuses a volume whose
  `depcheck` is a generation link.
- **Resources (a delta's export):** free space on the volume of at least 2x the sum of the dumps, about 240 MB RSS at the
  real npm count and about 1.5 GiB at the member limit, so the pod's memory limit is at least 2 GiB. The measurements
  are in the feed producer's README, "Filling the scanner database volume" (the producer is not part of this repository).
- **Fail closed:** a manifest that does not verify, a blob of another size or digest, an export refusal, a package older
  than the live one (unless `--allow-older`), a link that is a real directory (an older hand-filled volume: move it aside
  by hand), all leave the live generation as it was. Each run re-checks the live generation against its `.complete`;
  a difference (drift) fails the run and the generation is built again.
- **Rollback:** `--rollback=<component>` points the link at the newest generation older than the live one, or at
  `--to=<id>`, after verifying it against its `.complete`. The next update skips packages up to the sequence that was
  rolled back from, so the same package does not come back the same night. (`maven` has no feed sequence: the next
  nightly run builds the seeds' closure again and undoes a `--rollback=maven` unless the seeds changed.)
- **Retention:** per component `KEEP_GENERATIONS` generations (the live one included); an older one is deleted only when
  the generation after it is at least `MIN_GENERATION_AGE_HOURS` old. A generation newer than the live one (rolled back
  from) is kept. The run ends with the generation table in the log.
- **The licence key** is read from its file, sent only in the `Authorization` header, and is in no log line, error text,
  `status.json`, `history.jsonl` or `.complete`: everything written passes through a scrubber that masks it (and, for
  the registry front, the Basic form of the login and the token it hands out).
- **The image:** the export tool, `sign.py`, `common.py` and the package `__init__.py` are copied unchanged into
  `vendor/scripts/intel_feed/` by `python scan-runner/update-vendored-intel-feed.py` (the build context is this directory
  alone); `tests/test_k8s_1_scanner_data_update.py` fails on a stale copy. `cryptography` comes from the Semgrep hash lock;
  the build imports both modules and fails if it is missing.

## `run-scanner` and the Dependency-Check database (INT-09 part 9, P9-3 (ii))

A Dependency-Check Job that runs `--noupdate` (the volume is set, or the intel feed is on) mounts the volume's `depcheck/`
read-only at `/db/depcheck` and passes `--data /tmp/depcheck-data` (`services/k8s_scan_job_service.py`). Before the scanner
starts, `run-scanner` (only for Dependency-Check with `--noupdate`; any other Job is what it always was):

- copies `/db/depcheck/data` to the `--data` directory (K5 = 2: whether H2 opens a read-only file is not verified), without
  H2's lock and trace files. `/tmp` must hold the database: `MANUAL_SCAN_TMP_SIZE_LIMIT` is 2Gi by default and the
  size of `odc.mv.db` is unmeasured;
- does **not** start Dependency-Check, writes exit code 78 and the reason as `error_tail`, when `data/` holds no built
  database (`task.db_version` = `depcheck no_database`), when `updated.json.dc_version` is not the image's
  `DEPENDENCY_CHECK_VERSION` (`depcheck db_version_mismatch: <built by> != <image>`: the H2 format follows the version,
  so run the update job of this image), or when the copy fails (`depcheck copy_failed: <reason>`);
- otherwise records `task.db_version` = `depcheck <NVD data date, UTC> (dc <version>, feed <sequence>)`, which the scan
  readiness row `depcheck_db` reads (a warning past 30 days, K4; the scan still runs).

**What the first run in the cluster must check** (nothing below is verified): the updater under the image's Java 17;
the time, peak memory (`--java-opts=-Xmx..`; the default is `-XX:MaxRAMPercentage=70.0`, a guess) and the size of
`odc.mv.db` with the real 2002 to 2026 NVD files (about 236 MB packed); that `data.new` plus `data` plus `data.old`
fit the volume; that the volume supports `RENAME_EXCHANGE` (the log says `exchanged` or `renamed`); that a second
daily run on a delta changes `nvd_as_of` and loads only `modified`; the CronJob's `fsGroup`/user 65532 can write the
volume; and, with the namespace's egress closed, that the log has no connection error. The first real scan Job must
also confirm that every `--disable*` flag and `--noupdate` on the Job's command line
(`k8s_scan_job_service.DEPCHECK_OFFLINE_FLAGS`) exists in 12.2.2's CLI (an unknown flag stops Dependency-Check), and that
the read-only `subPath` mount of `depcheck/` works both when that directory is absent and when it is present, and that
`/tmp` (2Gi by default) holds the copy of `odc.mv.db`.

## `run-scanner` and the build sandbox's `resolve.json` (Manual Scan 07, part 07-3)

A Dependency-Check Job with the build sandbox (an init container that resolves Maven and Gradle dependencies into
`/build/deps`, plan MANUAL-SCAN-07, section 1) leaves `/build/resolve.json`. `scanner-depcheck`
mounts `/build` read-only. Before Dependency-Check starts (after the database check above, so a refused database is still
exit 78), `run-scanner` reads that file. Only Dependency-Check reads it, with or without `--noupdate`:

| `/build/resolve.json` | What happens |
|---|---|
| not there (a Job without the sandbox) | Nothing changes, byte for byte: no read of anything else, no new field in the task meta. |
| at least one module `resolved` | Dependency-Check runs. The task meta gets `build_resolution_summary` = `{"resolved": n, "failed": m}`; `failed` counts `failed`, `timed_out` and `refused`. |
| no module `resolved`, or `modules` is empty | Dependency-Check is **not** started, exit code **79**, `error_tail` = `the build sandbox resolved no module (<m> of <n> modules failed; first: <path>: <reason>)...`, or, for an empty `modules`, the file's top-level `reason` (a whole-workspace refusal such as `workspace_too_large`: top-level `status: "refused"`, `reason`, `modules: []`). The summary is recorded too. |
| there, but not the schema | The same as no module resolved (fail closed), with its own `error_tail`: `the build sandbox result resolve.json was not used because <what>...`. No summary. |

The file is read as hostile (the repository's build code could write it): it is opened without following a symbolic link
and without blocking on a pipe, must be a regular file of at most 1 MiB, strict JSON (`NaN` and `Infinity` refused),
`schema` the integer 1, at most 2000 modules, each with a `path` (the root module is `.`, never empty; relative, at most 512 characters, no control
character, backslash, `..` segment or absolute/drive start), a `tool` (`maven`, `gradle`) and a `status` (`resolved`,
`failed`, `timed_out`, `refused`); `artifacts` (whole number), `duration_s` (number), `reason` (text, at most 1000
characters) and `foreign_hosts` (at most 100 names) are checked when present. Optional top-level `status` (only `refused`, and then `modules` must be empty) and `reason` (text) are checked when present. Unknown keys are ignored. The reason is
redacted, cut to 100 characters and shown on one line. 79 is `BUILD_UNRESOLVED`; the numbers are in `runner.py`.

A file that passed these checks is also copied, byte for byte, to `/workspace/.reports/dependency-check--build-resolution.json`
(the Dependency-Check task's `build_resolution` report path), whatever the scan does next, including exit 79, so the
uploader sends it and the scan page can say why nothing was resolved. A file that failed a check is not copied. A copy that
cannot be written is logged and changes nothing else. A Job without the sandbox has no file and no copy.

Since MS-07N the module `tool` may also be `dotnet`, and each scanner counts only its own modules: Dependency-Check the
`maven` and `gradle` ones, Trivy the `dotnet` ones (`BUILD_CONSUMED_TOOLS`). A resolved .NET project does not start
Dependency-Check over Maven modules nobody resolved, nor the other way round.

## `run-scanner`, Trivy and the .NET lock files (MS-07N, part 07N-3)

Plan MS-07N. When the build sandbox restored .NET projects, the Trivy container
mounts only the build volume's `deps` directory, read-only, at `/build/deps`: the lock files
(`<project directory>/packages.lock.json`, `_root/` for the source root) and a byte-for-byte copy of the result,
`/build/deps/resolve.json`. The application passes two run-scanner options, before `--`:

| Option | What happens |
|---|---|
| `--build-deps /build/deps` | Trivy reads `<dir>/resolve.json` (only the `dotnet` modules count) and records `build_resolution_summary`; a valid file is copied to `/workspace/.reports/trivy--build-resolution.json`. After the usual `trivy fs` over the source, a second `trivy fs` scans a copy of the lock files alone (regular files, no symlink, at most 1000 of at most 16 MiB; the jars a Maven module left in `deps` are Dependency-Check's), with every flag of the first and its own `--output`; its `Results` are appended to the report, each `Target` under `/build/deps/`. `trivy fs` takes one target ("multiple targets cannot be specified"), hence the second pass. If that pass fails or its report cannot be merged, the exit code is **78** (`TRIVY_BUILD_DEPS_FAILED`): a report without the .NET projects must not read as complete. No lock file at all is one pass. |
| `--require-build-resolution` | Given only when the scope has no manifest Trivy reads without the sandbox. No `resolve.json`, one that fails the checks above, or no resolved `dotnet` module: Trivy is **not** started, exit **79**, `error_tail` names Trivy (`... Trivy was not started`). Without the flag Trivy runs whatever the sandbox did, and the page reads the result as incomplete. |

A Trivy task without `--build-deps` is what it always was. `Trivy Image` never reads the file.

## `run-scanner` and Gitleaks (SCANCFG-01 phase 3)

Gitleaks runs as `gitleaks dir` over the checkout (the clone is `--depth 1`, so there is no history to read), always
`--redact --report-format json --exit-code 0`, with the container's working directory as the base of the target: the
target is `.` or the scope path, so a finding's `File` is repository-relative like the CI template's. `run-scanner`
writes the configuration the argument list names (`/tmp/gitleaks-secops.toml`, `gitleaks_config_toml`): `[extend]` the
repository's own `/workspace/src/.gitleaks.toml` (a regular file of at most 256 KiB; else Gitleaks' defaults) and one
`[[allowlists]]` with the `--gitleaks-exclude-dir=NAME` and `--gitleaks-exclude-file=GLOB` values. The runner checks them
again and exits 78 (`GITLEAKS_NOT_STARTED`) when it cannot write the file.

## `run-scanner` and Grype (MS-GRYPE-01)

Grype runs as `grype dir:<source>[/<scope>] --output json --file <report> --exclude <glob>...`: the application writes the
whole argument list and run-scanner copies it (no `--fail-on`, so a finding is exit 0). The vulnerability database is not in
the image: Grype downloads it (about 218 MB, 3.5 GiB unpacked) into `GRYPE_DB_CACHE_DIR`, which the Job points at an emptyDir
of its own, `/grype-db`, mounted in the Grype container only; `GRYPE_CHECK_FOR_APP_UPDATE=false` stops its update check. After
the scan run-scanner runs `grype db status -o json` against that directory and records `grype-db <schema> built <UTC time>`
as the task's `db_version` (`runner.grype_db_version`); a failure there gives no line and never changes the exit code. The
runner needs egress to `grype.anchore.io` on port 443. A pod of an installation that scans offline never starts Grype: the
application refuses the scan (the shared database volume is a later part).

## Bumping a scanner version

Every scanner the image downloads is pinned twice in `Dockerfile`: its version
ARG and, right after it, the SHA-256 of the exact linux/amd64 file the build
fetches, then (every tool but Dependency-Check, which is one Java archive for
both architectures) `<TOOL>_SHA256_ARM64`, the SHA-256 of the linux/arm64 file
of the same version (RUNNER-ARM64-01). The build picks the file name and the
digest by its architecture (`dpkg --print-architecture`) and checks each
download with `sha256sum --check` before it unpacks or installs it, so a
version and its digests change together, in one commit.
`tests/test_sec_02_scan_runner_checksums.py` fails on a version without a
digest, on a tool without an arm64 digest, on an arm64 digest equal to the
amd64 one, on a guard that lets another architecture through and on a download
without a check. In every block below, read the amd64 line and the arm64 line
of the same checksums file; both come from the one verified file.

Take the digest from the release's own checksum material, after verifying that
material's signature; where the release signs the file itself instead
(OSV-Scanner's provenance, Dependency-Check's GPG signature), take it from the
file once that signature has verified. Never take it from a copy nothing has
verified, and never fetch a checksums file during the build: a checksum that
comes from the same place as the file only moves the trust. The commands below need `curl`,
`jq`, `cosign`, `slsa-verifier`, `gpg` and `pypi-attestations`; set `V` to the
new version, and each block ends by printing the value for the Dockerfile.

- **Trivy** (`TRIVY_SHA256`, `TRIVY_SHA256_ARM64`): `trivy_<version>_checksums.txt`, signed with
  cosign by the release workflow. The `.sigstore.json` file is a Sigstore
  bundle: cosign 2.x needs `--new-bundle-format` for it (without the flag it
  stops with "bundle does not contain cert for verification"). 0.77.0 was
  verified this way on 2026-12-10 with cosign 2.4.1 ("Verified OK").

  ```bash
  base="https://github.com/aquasecurity/trivy/releases/download/v$V"
  curl -fsSL -O "$base/trivy_${V}_checksums.txt" -O "$base/trivy_${V}_checksums.txt.sigstore.json"
  cosign verify-blob --new-bundle-format --bundle "trivy_${V}_checksums.txt.sigstore.json" \
    --certificate-identity "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v$V" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "trivy_${V}_checksums.txt"
  grep -E " trivy_${V}_Linux-(64bit|ARM64).tar.gz\$" "trivy_${V}_checksums.txt"   # amd64, arm64
  ```

- **OSV-Scanner** (`OSV_SCANNER_SHA256`, `OSV_SCANNER_SHA256_ARM64`): `osv-scanner_SHA256SUMS` is not
  signed; the binary has SLSA provenance, so verify the binary and compare.

  ```bash
  base="https://github.com/google/osv-scanner/releases/download/v$V"
  curl -fsSL -O "$base/multiple.intoto.jsonl" -O "$base/osv-scanner_SHA256SUMS"
  for arch in amd64 arm64; do   # the same steps for each architecture's binary
    curl -fsSL -O "$base/osv-scanner_linux_$arch"
    slsa-verifier verify-artifact "osv-scanner_linux_$arch" --provenance-path multiple.intoto.jsonl \
      --source-uri github.com/google/osv-scanner --source-tag "v$V"
    grep " osv-scanner_linux_$arch\$" osv-scanner_SHA256SUMS; sha256sum "osv-scanner_linux_$arch"  # both must agree
  done
  ```

- **Syft** (`SYFT_SHA256`, `SYFT_SHA256_ARM64`): `syft_<version>_checksums.txt`, with a cosign
  signature and certificate. 1.52.0 was signed by the release workflow on
  `main`; if cosign rejects the identity for a new release, read the one in the
  certificate and use it only if it is anchore/syft's release workflow.

  ```bash
  base="https://github.com/anchore/syft/releases/download/v$V"
  curl -fsSL -O "$base/syft_${V}_checksums.txt" -O "$base/syft_${V}_checksums.txt.sig" \
    -O "$base/syft_${V}_checksums.txt.pem"
  cosign verify-blob --certificate "syft_${V}_checksums.txt.pem" --signature "syft_${V}_checksums.txt.sig" \
    --certificate-identity 'https://github.com/anchore/syft/.github/workflows/release.yaml@refs/heads/main' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "syft_${V}_checksums.txt"
  grep -E " syft_${V}_linux_(amd64|arm64).tar.gz\$" "syft_${V}_checksums.txt"
  ```

- **Grype** (`GRYPE_SHA256`, `GRYPE_SHA256_ARM64`): `grype_<version>_checksums.txt`, signed with
  cosign by the release workflow on `main`. The `.sigstore.json` file is a
  Sigstore bundle, the Trivy style (not Syft's `.sig` and `.pem`): cosign 2.x
  needs `--new-bundle-format`. 0.122.1 was verified this way on 2026-12-11 with
  cosign 2.4.1 ("Verified OK"; the identity `refs/heads/dev` was refused).

  ```bash
  base="https://github.com/anchore/grype/releases/download/v$V"
  curl -fsSL -O "$base/grype_${V}_checksums.txt" -O "$base/grype_${V}_checksums.txt.sigstore.json"
  cosign verify-blob --new-bundle-format --bundle "grype_${V}_checksums.txt.sigstore.json" \
    --certificate-identity https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "grype_${V}_checksums.txt"
  grep -E " grype_${V}_linux_(amd64|arm64).tar.gz\$" "grype_${V}_checksums.txt"
  ```

  A Grype bump also moves the scanner database format and the `GRYPE_DB_SIZE_LIMIT` in
  `services/k8s_scan_job_service.py` (the database was 3.5 GiB unpacked on 2026-12-11).

- **Gitleaks** (`GITLEAKS_SHA256`, `GITLEAKS_SHA256_ARM64`): `gitleaks_<version>_checksums.txt`. No
  signature of it was checked when 8.30.1 was added (2026-10-23): look for one
  among the release's assets and verify it if the project publishes it; until
  then the digest only moves the trust to the release page.

  ```bash
  base="https://github.com/gitleaks/gitleaks/releases/download/v$V"
  curl -fsSL -O "$base/gitleaks_${V}_checksums.txt"
  grep -E " gitleaks_${V}_linux_(x64|arm64).tar.gz\$" "gitleaks_${V}_checksums.txt"   # amd64 is the x64 file
  ```

- **Dependency-Check** (`DEPENDENCY_CHECK_SHA256`, one digest for both
  architectures: the zip is Java and scripts, and the JRE is Debian's
  `openjdk-17-jre-headless` for the build's architecture): there is no checksum
  file; the zip is GPG-signed with the key the project publishes on
  <https://dependency-check.github.io/DependencyCheck/dependency-check-cli/>
  (`259A55407DD6C00299E6607EFFDE55BE73A2D1ED`).

  ```bash
  base="https://github.com/dependency-check/DependencyCheck/releases/download/v$V"
  curl -fsSL -O "$base/dependency-check-$V-release.zip" -O "$base/dependency-check-$V-release.zip.asc"
  export GNUPGHOME="$(mktemp -d)"
  gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys 259A55407DD6C00299E6607EFFDE55BE73A2D1ED
  gpg --verify "dependency-check-$V-release.zip.asc" "dependency-check-$V-release.zip"  # "Good signature"
  sha256sum "dependency-check-$V-release.zip"
  ```

- **Semgrep** (`SEMGREP_SHA256`, `SEMGREP_SHA256_ARM64`): the wheel pip picks in
  this image, today the `manylinux_2_34_x86_64` one on amd64 and the
  `manylinux_2_34_aarch64` one on arm64. PyPI lists their SHA-256 and a
  provenance attestation from Semgrep's release workflow. If several manylinux
  wheels of one architecture are listed, pin the one `pip download --no-deps
  --only-binary=:all: semgrep==$V` fetches in a `debian:bookworm-slim`
  container of that platform; a wrong pick fails the build rather than slipping
  through.

  ```bash
  for arch in x86_64 aarch64; do   # amd64, arm64
    curl -fsSL -H 'Accept: application/vnd.pypi.simple.v1+json' https://pypi.org/simple/semgrep/ \
      | jq -r --arg v "$V" --arg a "$arch" '.files[] | select(.filename | startswith("semgrep-\($v)-")
          and contains("manylinux") and endswith("_\($a).whl")) | "\(.hashes.sha256)  \(.filename)"'
  done
  pypi-attestations verify pypi --repository https://github.com/semgrep/semgrep-proprietary "pypi:<that file name>"
  ```

  Semgrep's own Python dependencies are pinned in `semgrep-requirements.txt`, the
  hash lock: every dependency as `name==version` with the SHA-256 of each file
  PyPI lists for that release, resolved inside this image's own base (same
  Python, same pip, `linux/amd64`). `pip-compile --generate-hashes` hashes every
  platform's wheels of a release, so the lock also covers the aarch64 wheels
  the arm64 build installs (checked 2026-12-21 for semgrep 1.177.0's 65
  requirements; the arm64 build installs it from the same lock). The build installs it with `pip install
  --require-hashes --no-deps --only-binary=:all:`, so pip refuses any file the
  lock does not name and cannot build a source archive, then installs the
  checked wheel above with `--no-deps`; `pip check` fails the build when that
  wheel needs something the lock lacks. After changing `SEMGREP_VERSION` and
  `SEMGREP_SHA256`, regenerate the lock in the same commit:

  ```bash
  scan-runner/update-semgrep-requirements.sh            # keeps the versions that still fit
  scan-runner/update-semgrep-requirements.sh --upgrade  # moves every dependency to the newest release that fits
  git diff scan-runner/semgrep-requirements.txt
  ```

  The script needs Docker and network access. It runs `pip-compile
  --generate-hashes` (wheels only, under `semgrep-constraints.txt`) in a
  throwaway `linux/amd64` container of the Dockerfile's own base image, and
  takes a few minutes, longer on an arm64 host, where amd64 runs emulated.
  Review the diff like any dependency change: the hashes are what PyPI lists
  when the script runs, so the lock catches a file swapped afterwards, not one
  that was already bad. If the script stops because pip finds no wheel for a
  dependency, do not lift `--only-binary` to get past it (a source build
  fetches build requirements that nothing checks); settle it in review.
  `tests/test_sec_02_scan_runner_checksums.py` fails when the lock is for
  another Semgrep version, disagrees with `semgrep-constraints.txt`, lists a
  requirement without a hash or names an index or a link list, and when the
  Dockerfile stops installing it with `--require-hashes`.

Then change the version and the digest ARGs together, build for both
architectures, and look for one `: OK` line per download in each build log. The repository has no Renovate
configuration for these ARGs; a version bump from any source must bring its
digest, or the build fails.

## Bumping the base image

`FROM` names `debian:bookworm-slim` and the digest of that tag's multi-arch index
(SEC-02b). Docker pulls by the digest and ignores the tag, so a rebuilt tag
changes nothing until someone moves the digest on purpose; the tag stays for the
reader. Move it to take Debian's rebuilds of the base layer (security fixes) or
another Debian release:

```bash
docker buildx imagetools inspect debian:bookworm-slim   # the first "Digest:" line, above "Manifests:"
```

Put that digest after `@sha256:` in `FROM`. Take the index's digest, the top one,
not a platform's manifest digest from the `Manifests:` list: `--platform` then
still chooses the variant, and a build for another architecture still stops at
the Dockerfile's guard with its message. The registry's own header for the tag
gives a second reading of the same value:

```bash
token="$(curl -fsS 'https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/debian:pull' | jq -r .token)"
curl -fsSI -H "Authorization: Bearer $token" \
  -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json' \
  https://registry-1.docker.io/v2/library/debian/manifests/bookworm-slim | grep -i '^docker-content-digest'
```

The digest pins the base layer only. The apt packages the first `RUN` installs
(Python, curl, git, Java, ...) still come from Debian's signed archive when the
image is built, and apt checks their signatures. A rebuilt `bookworm-slim` keeps
Python 3.11, so the lock stays valid; another Debian release changes the Python,
and then `scan-runner/update-semgrep-requirements.sh` has to run again (it
resolves inside the new base). Build afterwards and read the log as above.
