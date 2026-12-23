# Scan runner protocol

How a pull scan runner and the dashboard talk. The names, paths, headers, fields, status codes and limits below are
defined in two modules and nowhere else: `services/runner_protocol.py` (dashboard) and
`scan-runner/runner_agent/protocol.py` (runner, standard library only). `tests/test_runner_01_contract.py` checks that
the two agree and that every path and header name of both appears in this document.

Contract number: **2**. All calls go to the dashboard's address (the runner's configured `url`) under the prefix
`/api/runner/v1`. Bodies are JSON unless stated. Every answer carries `Cache-Control: no-store`. The runner sends
`User-Agent: scan-runner/<version> (<platform>; <machine>)`, `Accept: application/json`, and
`Content-Type: application/json` with a JSON body; the dashboard reads a body whatever its `Content-Type` says.

## The five endpoints

| # | Method and path | Authorized by |
|---|---|---|
| 1 | `POST` `/runners/verify` | runner token, `token` field of the body |
| 2 | `POST` `/runners/reset_authentication_token` | runner token, `token` field of the body |
| 3 | `POST` `/jobs/request` | runner token, `token` field of the body |
| 4 | `PUT` `/jobs/{job_id}` | job token, `token` field of the body |
| 5 | `PATCH` `/jobs/{job_id}/trace` | job token, `JOB-TOKEN` header |

A token never travels in the URL. The report upload (`POST /api/manual-scans/<job>/tasks/<task>/reports`, the job
token as `Authorization: Bearer`) is the scan callback, not part of this protocol; the runner's `upload-report` step
sends it.

### Refusals

Every refusal has the body `{"error": "<word>"}` and no other text:

| Status | Words | Meaning |
|---|---|---|
| 400 | `invalid_request`, `invalid_system_id`, `invalid_info`, `invalid_state`, `invalid_stage`, `invalid_range` | The body, a field or a header is malformed |
| 403 | `forbidden` | The token is unknown, of a deleted runner, of another job or attempt, expired, revoked, or the runner no longer holds the job |
| 403 | `licence_not_valid` | The installation's licence is locked (see "Locked licence") |
| 409 | `lease_race_lost` | Another request took the job; ask again |
| 413 | `too_large` | The body is over the limit |
| 416 | `range_mismatch` | The trace chunk does not start where the dashboard's copy ends |
| 429 | `too_many_failures` | Too many failed token checks from this address |
| 429 | (the rate limiter's own body) | Over the job request rate of endpoint 3 |

The same 403 `forbidden` answers an unknown token, a malformed one and a deleted runner's.

### 1. Verify

Request: `{"token": "srt_…", "system_id": "<id>", "info": {…}}`. `system_id` matches `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`.
The runner keeps it in a file (`system_id_file` in its configuration or `SCAN_RUNNER_SYSTEM_ID_FILE`; by default `.runner_system_id` next to the configuration file), so a restarted process sends the same id; the dashboard only records it (the lease owner `runner:<id>:<system_id>`, the job's `runner_system_id`, the first-contact audit row) and never fails or re-routes a job because it changed.
`info` (at most 16 KiB of JSON):

| Field | Value |
|---|---|
| `name`, `version`, `revision`, `platform`, `architecture` | text |
| `executor` | `in-process` or `kubernetes` |
| `contract` | the runner's contract number |
| `features.scanners` | `{scanner name: version}` of the scanners this runner can run |
| `features.tags_supported` | job tags this executor can run (an in-process runner: none; in the ZAP image: `dast`) |
| `features.scanner_data` | `none`, `cache` or `volume` |
| `features.volumes` | names of `provided` volumes the runner supplies from its own configuration (in-process: none) |
| `features.isolation` | `uid`, `none` or `pod` |
| `features.scanner_data_updated` | optional: `{component: time}`, when the scanner data the runner keeps was last known current (below) |

`features.scanner_data_updated` (part 4.3) is sent only by a runner whose `scanner_data` is `cache` or `volume`, and
only for components it holds. The keys are `osv`, `trivy-db`, `trivy-java-db`, `grype`, `depcheck` and `maven`; each
value is a UTC time to the second, exactly `YYYY-MM-DDTHH:MM:SSZ` (`2026-12-20T08:00:00Z`). A `cache` runner sends the
time of each complete live generation it made; a `volume` runner sends what the scanner data updater recorded in the
volume's `.state/status.json` (the time of its last check of a component that ended `updated` or `unchanged`, else the
time of the generation it names; nothing for a component it reports `disabled` or `nothing_to_do`). A Kubernetes runner
reads that file only when the volume's `.state` is mounted read-only in its own pod (`scanner_data_status_dir`,
`SCAN_RUNNER_SCANNER_DATA_STATUS_DIR`); it asks the cluster nothing about the updater. The dashboard keeps only the
known components whose time has exactly this form and drops the rest, and the whole field when it is not an object:
its shape never refuses a runner. It is additive, so the contract number is unchanged: a dashboard that does not know it
drops it as an unknown feature, and a runner that does not send it is shown as "not reported".

Routing reads which components the field names, never their times (RUNNER-01 F9, below under "3. Request a job"). A
runner that sends the field (at least one component kept) is given a job only when it names every component the job's
scanners read from its data; a runner that does not send it, or whose every entry was dropped, is routed as before. The
table of which scanner reads which component is `SCANNER_DATA_COMPONENTS` in both protocol modules: Trivy and Trivy
Image read `trivy-db` and `trivy-java-db`, OSV-Scanner `osv`, Grype `grype`, Dependency-Check `depcheck`. `maven` is
read by no entry: the updater always keeps its link. Which scanners read the runner's data depends on its mode: a
`cache` runner's every scanner of that table; a `volume` runner's Trivy, Trivy Image and OSV-Scanner when the job froze
a scanner database volume, and Dependency-Check when it also runs in feed mode (the steps that mount the volume); a
`none` runner's none. The age of the data stays a readiness warning and never stops a job.

Answer 200: `{"id", "name", "tag_list", "run_untagged", "contract_min", "contract_max", "feed_mode"}` and the header
`X-Runner-Feed-Mode` (`1` or `0`). Refusals: 400, 403, 413, 429.

### 2. Reset the runner token

Request: `{"token": "srt_…"}`. Answer 200: `{"token": "srt_…"}`, the new token; the old one stops at once.
Refusals: 400, 403, 413, 429.

### 3. Request a job

Request: as verify. Body at most 32 KiB. At most 120 requests a minute per runner (429 above).

| Status | Body | Headers |
|---|---|---|
| 201 | the job answer | `X-Runner-Feed-Mode` |
| 204 | none: no job (none waiting, paused runner, scan runs disabled, direct dispatch mode) | `X-Runner-Feed-Mode`; `X-Runner-Contract: <min>-<max>` when the runner's contract is not served |
| 409 | `lease_race_lost` | `X-Runner-Feed-Mode` |

A job is handed only to a runner that can run it: not paused; its tags (`tag_list` limited to
`features.tags_supported`) cover the job's tags, or the job has none and `run_untagged` is set; every scanner of the
job is in `features.scanners`; a job that needs the scanner database volume goes only to `scanner_data: volume`; every
`provided` volume the job names other than the scanner database is in `features.volumes`; and, when the runner sends
`features.scanner_data_updated`, every data component the job reads from the runner's data is named there (presence
only; see "1. Verify"). A Kubernetes runner sends that field only when the scanner database claim's `.state` directory is
readable in its own pod (`SCAN_RUNNER_SCANNER_DATA_STATUS_DIR`); without it, it is routed by mode alone, and a step whose
`sub_path` is missing on the claim fails the attempt when its pod cannot start (`executor_error`).

### 4. State report

`PUT /jobs/{job_id}`, body at most 64 KiB:

| Field | Value |
|---|---|
| `token` | the job token |
| `state` | `running`, `success`, `failed` or `cancelled` |
| `failure_reason` | with `failed` only: `runner_refused`, `executor_error`, `step_failed`, `timeout`, `destination_refused`, `runner_shutdown` |
| `stages` | optional, `{step name: {started_at, finished_at, exit_code, reason}}`; times RFC 3339 (at most 40 characters), `reason` at most 200 characters |
| `images` | optional, `{step name: image reference}` (at most 512 characters) |

A stage or image name must be a step of the job (400 `invalid_stage`). Answer 200 `{}` with the headers `Job-Status`
(`running` or `canceling`) and `X-Runner-Trace-Update-Interval` (seconds). A final state sent again is answered 200
without effect; another state after a final one is 403. When the dashboard cannot take the stage records (400 or 413),
the runner sends the state again without `stages` and `images`.

The last report upload of a job can end it (all its reports imported) while the runner is still in its last step. The
runner's remaining calls of that attempt (trace, stage records, final state) are still taken; they do not change the
job's status.

The report upload can also fail the attempt while the runner is still in its last step: every task of the job failed
(the job waits for a retry), or the upload ended the job at once (`dead_letter`: a refused scan login, a refused API
document, a project exclusion; the job token is revoked with it). The attempt's trace and state reports are then still
taken until the attempt's lease runs out, at most 120 seconds after that upload, so a scan that fails within seconds
keeps its log:

- these calls do not move the lease, and the job is not leased again before the lease runs out;
- a state report records only the runner's state, stage records and images; the job's status, its tasks and its
  findings stay as the upload left them, whatever state the runner reports;
- the trace keeps its limits (64 KiB a request, 4 MiB a step) and its masking;
- 403 as before: after the lease ran out, after the runner's final state (the same final state again is 200), for an
  earlier attempt's token, for a job a cancel was asked for, for a job that ended any other way (timed out, cancelled,
  lost);
- the report upload keeps its own rules; this changes nothing about it.

A runner of contract 2 that does not know this simply no longer gets a 403 in this case, so the contract is unchanged.

### 5. Trace

`PATCH /jobs/{job_id}/trace?stage=<step name>` (the query parameter `stage`), headers `JOB-TOKEN: <job token>` and
`Content-Range: <first>-<last>` (byte offsets within that step's log, both inclusive), body plain text
(`Content-Type: text/plain; charset=utf-8`), at most 64 KiB a request.

| Status | Meaning | Headers |
|---|---|---|
| 202 | appended, already held (a repeat), or past the 4 MiB per-step limit (counted, not stored) | `Range: 0-<n>`, `Job-Status`, `X-Runner-Trace-Update-Interval` |
| 416 | another offset (`range_mismatch`) | `Range: 0-<n>`, `Job-Status`, `X-Runner-Trace-Update-Interval` |
| 400 | `invalid_stage`, `invalid_range` (malformed, or not as long as the body), `invalid_request` (empty body) | |
| 403, 413, 429 | as above | |

The dashboard masks known secrets in each chunk before storing it.

## Offsets

`Range: 0-<n>` says the dashboard holds `n` bytes of that step's log; the next chunk starts at byte `n`. After a 416
the runner resends from `n`. A chunk that lies wholly within what the dashboard holds is answered 202 and changes
nothing. Past 4 MiB of one step the dashboard stores nothing more but keeps counting, so the runner moves on.

## The job answer

The 201 body of endpoint 3:

| Field | Value |
|---|---|
| `id` | the job's id |
| `token` | the job token of this attempt (used by endpoints 4 and 5 and by the report upload) |
| `attempt` | the attempt number |
| `contract` | the contract the answer is written in; a runner refuses any other (`failed`, `runner_refused`) |
| `job_info` | `{kind, project_id, environment_id}`; `kind` is `repository` or `dast` |
| `runner_info` | `{timeout, trace_update_interval, keepalive}` in seconds |
| `steps` | the steps, in order (below) |
| `credentials` | `[{name, files, path, mode}]` (below) |
| `volumes` | `[{name, type, size_limit?, read_only?, source?}]` (below) |
| `files` | `[{name, files, path, mode}]`: non-secret files, only for DAST jobs; an in-process runner writes them only in the ZAP image (below) and refuses any otherwise |
| `images` | `{zap, build}`: image references for steps of those images, or null; `zap` is null for an `in-process` runner, which runs ZAP from the image it runs in |
| `pod` | only for a runner whose executor is `kubernetes`: what it renders the scan Job from (below) |

A step: `{name, command, image, args, env, working_dir, user?, credentials, mounts}`.

- `command` is one of `checkout`, `run-scanner`, `upload-report`, `runner-tools`, `zap-home-seed`, `build-sandbox`.
- `image` is `runner`, `zap` or `build`; `user` the numeric user the step runs as.
- `credentials` lists credential names; `mounts` holds `workspace`, `tmp`, or `{volume, path, read_only, sub_path?}`.
- The `upload-report` step's `args` never contain `--callback-base`. The runner puts its own `--callback-base <url>`
  in front; it refuses an answer that names one.

A credential: `name` is `clone`, `callback`, `image-registry`, `registry-ca`, `build-registry` or `dast-login`.

- `files` maps a file name to its content.
- `path` is the directory the step's arguments and variables read the files from. An in-process runner accepts only a
  path under its credential roots (`/var/run/secrets`, `/etc/image-registry`), outside its work directories.
- `mode` is the files' octal mode (`0400`). The in-process executor takes read bits only.
- The `token` file of `clone` and `callback` reaches the step as the variable `RUNNER_CLONE_TOKEN` or
  `RUNNER_CALLBACK_TOKEN`, never as a file.

A volume: `type` is `scratch` (empty, the job's own, `size_limit`) or `provided`. A `provided` volume is supplied by
the runner and names its `source` (`{kind: pvc|secret|configmap, name}`). The scanner database is the volume
`scanner-db`, bound read-only with a `sub_path` of `osv`, `trivy/db`, `trivy/java-db`, `depcheck` or `maven`, or, for
a `cache` runner only, `grype`.

### `pod`: what a Kubernetes runner renders the Job from

A runner whose `info.executor` is `kubernetes` also gets `pod` (no other runner does, and neither does a runner that
announced `scanner_data: cache`, whose steps have no pod of their own). It carries what the fields above do not and the
scan Job needs; no secret value is in it.

| Field | Value |
|---|---|
| `labels` | the pod labels the job adds after the four base labels, in order (network policy selectors such as `secops.io/kind`, `secops.io/build-sandbox`, `secops.io/image-registry`) |
| `annotations` | the pod annotations, in order |
| `volumes` | every pod volume in pod order: `{name, type: scratch, size_limit}` or `{..., size_limit_from: workspace or tmp}`; `{name, type: credential, credential, mode, items?}`; `{name, type: provided, source: {kind, name}, read_only? (pvc), mode? (configmap, secret), items? (secret)}`; `{name, type: file, file, mode}`. `mode` is an integer (`256` is `0400`), `items` is `[{key, path}]` |
| `steps` | one entry per step, in the order of `steps`: `{name, mounts, env?, resources?}`. `mounts` is every mount, credential and file mounts included: `{volume, path, sub_path?, read_only?}` (`read_only` only where the Job has it). `env` is the ordered `[{name, value}]` list, absent when the container has no variables. `resources` (`{requests, limits}`) only for `run-scanner` and `build-sandbox`; the other steps' are the renderer's constants |
| `feed_credential_secret` | the feed login Secret the job froze, or null; admission refuses any other volume that names it, mounted or not |

The runner's own configuration gives the rest: namespace, service account, its own image, its dashboard address, the
sizes of the `workspace` and `tmp` scratch volumes, the proxy variables of the `checkout` step. The attempt's Secret
and ConfigMap names follow from the job id and the attempt (`mscan-callback-<job>-<attempt>` and the rest). The build
volume's size is the job's: a literal `size_limit`, the same value as the build sandbox's `--size-limit` argument.

A credential's Secret is written with the keys its volume's `items` name (the credential's `files` are keyed by
`items[].path`); the `image-registry` Secret is of type `kubernetes.io/dockerconfigjson`, every other one `Opaque`. A
credential volume whose credential the answer does not carry (no step mounts it) gets an empty Secret. The dashboard's
code for all of this is `services/k8s_job_render.py` (`pod_from_plan`, `plan_from_answer`, `attempt_object_names`,
`credential_secret_data`, `file_config_map_data`), standard library only so the runner can carry the same file.

`pod` is an additive field: the contract stays `2`. A Kubernetes runner refuses an answer without it (`runner_refused`).

What the Kubernetes runner checks before it creates anything (all `runner_refused`): every step's command is one of
the vocabulary and runs in the image it names; the ZAP and build images are pinned by their digest; the upload step's
arguments carry no `--callback-base` (the runner writes its own); the clone credential is mounted only by `checkout` and
the callback credential only by `upload-report`; `pod.labels` sets none of the four base labels and not the runner's
own `secops.io/runner`; each `provided` volume names exactly the claim, ConfigMap or Secret the runner was configured
with (`scanner-db` a read-only claim); and the rendered Job passes the same isolation rules as the dashboard's
(`admission_violations_for`). Its Job, Secrets and ConfigMap carry one label more than the direct path's:
`secops.io/runner=<runner id>`.

### What an in-process runner runs, by `scanner_data`

`none`: it announces Trivy, Trivy Image, Semgrep, OSV-Scanner, Syft and Gitleaks when their binaries are present. It never
announces Grype or Dependency-Check:

- Grype's database goes to `/grype-db`, outside the work directories `/workspace` and `/tmp`.
- Dependency-Check needs the build sandbox.

`cache`: the runner keeps the data of Trivy, Trivy Image, OSV-Scanner and Grype itself, under its data directory, and
refreshes a component older than 24 hours while it is idle (never while the dashboard says it is in feed mode, and never
while the scanner data updater's status file is in that directory: it then announces `volume` instead). The refresh runs in
a thread of its own beside the job requests, never two at once, and a job may run meanwhile; the runner keeps asking at its
normal interval and announces, on each request, the scanners whose data is complete at that moment (none of the four on a
fresh volume; Semgrep, Gitleaks and Syft need no data). It stops when the runner is asked to stop and when the dashboard says
the installation is in feed mode. A job binds the generation directory its link named when the job was planned, not the
link. A job for it carries, instead of what a `none` job carries:

- Trivy and Trivy Image: `--skip-db-update --skip-java-db-update` and no `--offline-scan`, with `trivy/db` and `trivy/java-db`
  bound at `/tmp/trivy-cache/db` and `/tmp/trivy-cache/java-db`;
- OSV-Scanner: `--offline`, `osv` bound at `/tmp/osv-db`, `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/tmp/osv-db`;
- Grype: `grype` bound at `/tmp/grype-db`, `GRYPE_DB_CACHE_DIR=/tmp/grype-db`, `GRYPE_DB_AUTO_UPDATE=false`.

A `cache` runner announces a scanner that keeps a database only once every component the scanner reads has a complete live
generation (Trivy and Trivy Image: both Trivy databases; OSV-Scanner: the OSV dumps; Grype: its database), and refuses a
binding of data it does not hold complete. It never announces Dependency-Check. A job that froze a scanner database volume
or ran in feed mode is not given to it.

A `cache` runner may be limited to the data of the scanners it is meant to run: `data_scanners` in its `[runners.in_process]`
table, or `SCAN_RUNNER_DATA_SCANNERS` in the Compose shortcut, a comma-separated list in the application's spelling (for
example `Trivy,Semgrep,Gitleaks`; the names are those of `features.scanners` and `ZAP`, matched without regard to case).
Unset or empty in the environment: every component, as before. The runner then downloads, refreshes, announces and
prunes only the components those scanners read (Trivy and Trivy Image: `trivy-db` and `trivy-java-db`; OSV-Scanner:
`osv`; Grype: `grype`; Semgrep, Gitleaks, Syft and ZAP read none), the first-named scanner's first. A scanner whose data
is out of scope is not announced, `features.scanner_data_updated` has no key for a component out of scope, and its
refresh is never started or reported. Data already on disk for such a component stays where it is, untouched and unused.
An unknown name, or a list with no name in it, stops the runner at start with a message that names the allowed values. The
option has no effect in `none` and `volume` mode.

`volume`: it also leaves out Grype and OSV-Scanner, whose bindings are `/grype-db` and `/db/osv`.

Routing gives a job only to a runner that announces each of its scanners.

### DAST in an in-process runner (part 3.1)

A runner that finds ZAP (`/zap/zap.sh`) runs inside the ZAP image: the Compose profile `dast` starts it with the agent and
the step commands copied in, read-only, at `/opt/scan-runner`. It announces `ZAP` (its version from the jar's name) and the
tag `dast`, and every step runs as ZAP's user (1000). A DAST job answer for it is the Kubernetes Job's, with `images.zap`
null:

- `runner-tools` starts no process: what it copies is in `/opt/scan-runner` already, which the runner checks; it is
  recorded as done with one log line.
- `zap-home-seed` copies `.ZAP` and `.ZAP_D` from the image's own home, kept at `/opt/zap-home-seed` (the home itself
  is an empty work directory), into `/home/zap`.
- `scanner-zap` runs `run-scanner` with the Job's arguments, in `/zap/wrk`. `/zap/wrk` and `/home/zap` are work
  directories: emptied before and after every job, like `/workspace` and `/tmp`.
- The `dast-login` credential is written for `scanner-zap` only, and removed when it ends. The API document (`files`)
  is written the same way, under the file root `/var/run/secops-dast-spec`.

Before it admits the job and again right before `scanner-zap`, the runner resolves every address the step reaches (the
target or API document address `-t`, the origin `-O`, the login check address and the login's token endpoint). When one
resolves to a loopback, private, link-local, shared, multicast or reserved address, or to one of the runner's own
networks, it refuses the job with `destination_refused`. `allowed_target_cidrs` (`SCAN_RUNNER_ALLOWED_TARGET_CIDRS`)
opens the networks it lists, and `allow_private_targets` (`SCAN_RUNNER_ALLOW_PRIVATE_TARGETS`) opens every address.
A name that does not resolve passes: run-scanner's reachability check reports it.

## The lease

A 201 leases the job to the runner for 60 seconds. The first `PUT running` acknowledges the lease. An unacknowledged
lease that runs out gives the job back without spending an attempt.

Every accepted state report, trace chunk and report upload of a job still in flight moves the lease to 120 seconds from
then (not the calls taken after the job's reports ended or failed it, under "4. State report"). The runner sends a
state report at least every `keepalive` seconds (30) and its trace every `trace_update_interval` seconds (3).

An acknowledged lease that runs out ends the attempt as lost: the attempt is spent and a retry follows within the
job's budget. The old job token then gets 403.

## Cancel

A cancel asked in the dashboard answers every later state report and trace chunk with `Job-Status: canceling`. The
runner stops the job (SIGTERM, a grace period, then SIGKILL) and reports `cancelled`, and the dashboard then ends the
job. The job token stays valid for these calls after the cancel; the report upload is refused. A runner that never
confirms keeps the job's slot until its lease runs out. A runner reports `cancelled` only once the job is seen stopped
(a Kubernetes runner: once a read of the Job answers that it is gone, its pods deleted first); when it cannot see that,
it reports nothing, and the lease decides.

## Locked licence

While the installation's licence is locked, every `/api/` call answers 403 with
`{"error": "licence_not_valid", "reason": "<state>", "message": "<fixed sentence>"}`, before the token is read. This is
not a refused token:

- Idle: the runner asks again every 60 seconds, keeps its token and does not read it again.
- In a job: the job goes on. Its state reports and trace are retried as in an outage; the lease is not renewed while
  locked. When the licence is valid again before the lease runs out, the job ends normally. Otherwise the dashboard
  ends the attempt as lost. A report uploaded while locked ends the job as `dead_letter`.

## Versioning

The runner sends its `contract` in `info`. The dashboard serves the current contract and the one before it
(`contract_min`, `contract_max` in the verify answer). To another contract, endpoint 3 answers 204 with
`X-Runner-Contract: <min>-<max>`. The job answer carries the contract it is written in, and the runner refuses an
answer in another. A change a runner of the previous contract would get wrong raises the contract number.

## What a runner never does with a job's secrets

The job token, the credential files and every string inside them are the job's secrets. A runner never:

- writes them to its log, a stage record or the trace (it masks them in the trace before sending; the dashboard masks
  again);
- passes them as a command-line argument (the tokens travel in the two variables above, the files in their directory);
- leaves a credential's files after the step that named it, or any of them after the job (an in-process runner empties
  its credential roots at start-up);
- sends the job token anywhere but the dashboard address of its own configuration, whatever the answer says;
- stores the job answer.
