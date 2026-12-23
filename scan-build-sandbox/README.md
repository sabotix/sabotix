# scan-build-sandbox

The image of the `build-sandbox` init container of a manual scan (plan MANUAL-SCAN-07,
part 07-1). It resolves a Maven or Gradle project's dependencies into a directory of jars, so that Dependency-Check can
scan what the project really pulls in. It is a separate image from `scan-runner` (decision S1): the scanner pods do not
grow a JDK and two build tools, and a Maven bump does not wait for a Semgrep bump.

It contains Temurin JDK 17, Maven 3.9.x, Gradle 8.x, the .NET SDKs 8, 9 and 10 (MS-07N), Python 3 (standard library
only) and `resolve-deps`. It runs as UID/GID 65532. Since MS-07N it
also restores .NET projects with `dotnet restore`, so that Trivy can read the lock files; see ".NET (MS-07N)" below.

**This directory is the image and its entry point (part 07-1).** The Job manifest that runs it, the admission rules and
the settings are the application's (07-2, `services/k8s_scan_job_service.py`); the reader that decides from its result
whether Dependency-Check starts is the runner's (07-3, `scan-runner/runner.py` `build_resolution()`); the scan page reads
it through `services/scan_diagnostics_service.build_resolution_summary`. All three agree on `resolve.json` as described
below, and `tests/test_manual_scan_07_resolve_contract.py` feeds the files this entry point writes to both readers. The
image is not published and no cluster runs it yet (07-4, 07-5).

## What runs

The entry point is `/opt/scan-sandbox/resolve-deps`, a two-line shell wrapper around `sandbox.py`. The Job passes it
arguments (there is no shell and no other command):

```
resolve-deps --source /build/src --copy-from /workspace/src --out /build/deps --meta /build/resolve.json \
             --timeout 900 [--tool auto|maven|gradle] [--scope DIR ...] [--size-limit 4Gi] \
             [--mirror URL --registry-profile NAME --auth-type none|basic|bearer|header [--auth-header NAME]
              --credential-dir /secrets/registry --verify-tls true]
```

- `--copy-from` (a read-only checkout, default `/workspace/src`) is copied to `--source` without `.git`. All work happens on
  that copy, so the tree the scanners read never changes when Gradle writes `.gradle/` or Maven writes `target/`.
- `--scope` names directories to resolve (default: the whole tree). A scope with `..`, an absolute path, a link out of
  the tree, or one that is not a directory refuses the whole workspace (nothing is resolved; see "resolve.json").
- Without `--mirror` the sandbox reaches the public Maven Central and the Gradle plugin portal and nothing else
  (decision S3). With one it reaches that host and nothing else. A profile that is `http`, or has `--verify-tls false`,
  is refused (decision S4). `--allow-loopback-http` exists for the tests' server on 127.0.0.1; the application never
  passes it; the Job's admission refuses a `build-sandbox` container that carries it, and the parser takes no
  abbreviation of an option, so `--allow-loop` is an error rather than a way round that check.
- Credentials are read from files in `--credential-dir`: `secret`, and `username` for `basic`. The auth type `header`
  sends `secret` as the value of the header `--auth-header`; `bearer` sends `Authorization: Bearer <secret>`.

- `--ca-file PATH` (REG-CA-01 part 3; the Job passes `/var/run/secrets/secops-registry-ca/ca.pem` when a frozen registry
  profile has a corporate CA of its own) is a PEM file with the certificates of that authority. The sandbox trusts them
  besides the public ones, for the tools it starts and for its own HTTPS probe, and writes only into `/build/.sandbox`
  (the root file system stays read-only):
  - Maven and Gradle: a copy of the JDK's `$JAVA_HOME/lib/security/cacerts` is `.sandbox/truststore`; `keytool -importcert
    -noprompt -trustcacerts` adds each certificate under its own alias (`secops-registry-ca-<n>-<sha256 prefix>`);
    `MAVEN_OPTS` and Gradle's `-Dorg.gradle.jvmargs` get `-Djavax.net.ssl.trustStore=<copy>
    -Djavax.net.ssl.trustStorePassword=changeit` (the JDK's public default password). A .NET only run (`--tool dotnet`)
    builds no truststore.
  - .NET and the stub probe: OpenSSL reads one file, so `.sandbox/ca-bundle.pem` is `/etc/ssl/certs/ca-certificates.crt`
    followed by the certificates; `dotnet` gets it as `SSL_CERT_FILE`, and `registry_serves` loads it into its TLS context.
  - A file that is missing or unreadable (`ca_file_missing`), has no certificate, holds a private key, is not PEM text or
    which keytool refuses (`ca_file_invalid`), or a JDK without `keytool` or `cacerts` and a system without its CA file
    (`tool_missing`), refuses the whole workspace. No reason carries a byte of the file; `resolve.json` gets
    `ca_file: true` and nothing else. The truststore and the bundle are removed when the run ends.
  - Without `--ca-file` none of this runs: the command lines and environments are byte for byte what they were. The image
    needs no change for it: the Temurin JDK it unpacks has `bin/keytool` and `lib/security/cacerts`, and `ca-certificates`
    is installed, but a new image (digest) must be built and pinned for the application to pass the flag to.

Per module it then runs, from a clean environment (a fixed set of variables; `MAVEN_OPTS`, `JAVA_TOOL_OPTIONS`,
`GRADLE_OPTS` and the like of the Job are not inherited):

- Maven: one goal, called directly, so no lifecycle phase and no plugin bound to a phase runs:
  `mvn --batch-mode -s <settings.xml> -Dmaven.repo.local=<m2> -f <pom> org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies`.
- Gradle: `gradle --no-daemon --init-script <init.gradle> -p <module> secopsResolveDependencies`, a task the init script
  adds. It copies the resolved runtime and compile classpaths of every project in the build, never the test ones.

It **never runs `mvnw` or `gradlew`**. A wrapper is a script the repository controls that downloads and runs a build tool
from an address the repository names. The image's own Maven and Gradle are used; the version a wrapper asks for is read as
text and recorded in `resolve.json` (`wrapper_versions`).

The sandbox **always exits 0**. A failed resolution must not stop Dependency-Check and the other scanners; the result is
in `resolve.json`. If the container itself dies (killed, or `/build` is full so the file cannot be written) it exits
non-zero, the init container fails and so does the Job: Dependency-Check never starts without a result. `run-scanner`
treats a missing file as "this Job has no sandbox", which is only true of a Job that has no `build-sandbox` container.

## Findings that differ from the plan

Measured on 2026-10-10 with Maven 3.9.11, Gradle 8.14.3 and a JDK 21 against a loopback mirror in front of Maven Central
(the tests in `tests/test_manual_scan_07_sandbox_entrypoint.py`). Docker could not be used on that machine (Debian's
mirrors are blocked), so the image itself was not built; see "Building and testing".

1. **`MAVEN_PROJECTBASEDIR` does not isolate `.mvn/`.** The Maven 3.9 `mvn` script finds `.mvn/` by walking up from the
   working directory and exports its own `MAVEN_BASEDIR`; a `MAVEN_PROJECTBASEDIR` set in the environment is overwritten
   and has no effect. A repository's `.mvn/maven.config`, `.mvn/jvm.config` and `.mvn/extensions.xml` would be read.
   What the sandbox does instead: it sets `MAVEN_BASEDIR` (the variable the script really reads) to an empty directory of
   its own, `.sandbox/basedir`, and also sets `MAVEN_PROJECTBASEDIR` to it. Once per run it checks that this holds against
   the Maven in the image: a planted `.mvn/jvm.config` with a JVM option that does not exist must not stop `mvn --version`.
   When that check fails and the module has a `.mvn/` directory, the module is `refused` with
   `mvn_dir_isolation_unverified`.
2. **`excludeScope=test` is rejected by plugin 3.8.1** ("Excluding every artifact inside 'test' resolution scope means
   excluding everything"). The goal therefore runs in two passes, `includeScope=runtime` (runtime and compile) and then
   `includeScope=provided`. Test dependencies are in neither. `system` scope dependencies are files the repository names
   by path; the scanners read them from the source tree.
3. **Inter-module Maven dependencies do not resolve without a build.** `copy-dependencies` on a module that depends on a
   sibling of its own reactor looks the sibling up in the registry, where it is not. The sandbox writes a stub for each
   sibling (a pom, and an empty jar under the sibling's coordinates) into the run's own `m2`, and removes the stubs'
   copies from `deps/` afterwards, so no empty jar is scanned and nothing is reported as resolved that was not.
   **A stub must not hide a real artifact (MS-07-F1).** Maven prefers the local repository to the registry, so a stub
   under a real library's coordinates would keep the real jar out of the scan. Before a stub is written the sandbox asks
   the profile's registry (the one address it is allowed to reach; with no profile, Maven Central) whether it serves the
   coordinate: one `HEAD` for the pom (the version's `maven-metadata.xml` for a `-SNAPSHOT`; a `GET` when the registry
   answers 405 or 501), the credential in the header Maven uses, no proxy, no redirect followed, only the status line
   read. `200`: no stub, the real artifact resolves, note `shadowed_by_registry`. `404` or `410`: the stub, as before,
   except that a `HEAD` that answers `404` is confirmed with one `GET` of the same path first (some proxies answer a `HEAD`
   with 404 for what they serve; MS-07-F1-F): the `GET` is closed after the status line, with no body read; its `200` means
   the registry serves it (no stub, `shadowed_by_registry`), its `404` or `410` means the stub, as before. Anything else
   (timeout, refused connection, TLS error, 3xx, 401, 403, 5xx, from either request): the stub, as before, note
   `stub_probe_failed`. At most `MAX_STUB_PROBES` (200) requests are sent (an unpublished sibling, the usual case, costs
   two), within `STUB_PROBE_TOTAL_SECONDS` (240) and the run's own deadline; one beyond the limit (a `HEAD` 404 with no
   request left for its `GET` included), and one left when that time is spent (or whose request the remaining
   time cut short), gets no stub and `stub_probe_limit`: the repository orders the coordinates, so it must not be able to
   spend the time on decoys. `STUB_PROBE_SECONDS` (10) bounds a request as a whole (lookup, connect, every header line),
   not one socket read. The `stub_path()` check (MS07-03) runs before the request, and a group with an empty segment
   (`org.apache.logging.log4j.`, `org..apache`) gets no stub and no request: it names the real group's local directory
   but a `//` path on the registry.
4. **A `reason` is a code, optionally followed by a line of the tool's own output** (redacted, at most 200 characters).
   The codes are listed under "resolve.json".

## resolve.json

Written to `--meta` (by default `/build/resolve.json`), schema 1, as plan section 1.7 ("Schema contract") sets it:

```json
{
 "schema": 1,
 "tool_versions": {"maven": "3.9.16", "gradle": "8.14.6", "java": "17.0.20"},
 "mirror_host": "repo.maven.apache.org",
 "registry_profile": null,
 "modules": [
  {"path": "services/api", "tool": "maven", "status": "resolved", "artifacts": 118, "duration_s": 41.2,
   "reason": null, "foreign_hosts": []}
 ],
 "started_at": "2026-10-10T08:00:00Z",
 "finished_at": "2026-10-10T08:00:44Z",
 "wrapper_versions": {"gradle": "8.5"}
}
```

- **Top level.** `schema` is the integer 1 and `modules` is a list (at most 2000; this writer stays well below: 100
  resolved or failed, 100 more written down as refused with `too_many_modules`). When the **whole workspace** is refused
  (an arguments, registry, credential, scope or source problem, a copy that does not fit, an internal error, or a result
  over 900 KiB) the document has top-level `"status": "refused"` and a `"reason"` (`<code>[: <detail>]`), and `modules`
  is `[]`; the readers treat a refused document that lists modules as a schema error. A scope with no `pom.xml` or
  `settings.gradle` is not a refusal: `modules` is `[]` and there is no top-level `status`. `run-scanner` does not start
  Dependency-Check for either (exit 79), and the page tells the two apart.
- **Per module.** `path`, `tool` (`maven` or `gradle`, never `auto`) and `status` are always present; the rest is
  optional to the readers and always written here.
- `status`: `resolved`, `failed`, `timed_out` or `refused`. `artifacts` is the number of distinct jars written for the
  module (for Gradle, distinct file paths across all projects of the build). `duration_s` is wall-clock seconds.
- `path` is relative to `--source`, at most 512 characters, with no control character, backslash, `..` part or
  absolute start; a module at the top of the tree is `.` (an empty path is a schema error). A directory whose name cannot
  be written that way is refused (`invalid_path`) under its name with each such character replaced by `?`. The jars of
  `.` are in `--out/_root` (the directory name `_root` stands for `.`; every other module's jars are in
  `--out/<path>`), so Dependency-Check's `--scan /build/deps` finds every module's jars and the scan report names
  `/build/deps/_root/...` for the root module.
- **Limits that leave a record.** A `pom.xml` or `settings.gradle` deeper than 12 directories, or after the 500th
  manifest, is not resolved, and it is not dropped either: unless a listed module reaches it, it is written down as
  `refused` with `too_many_modules` and the limit in its detail, so the file never reads as complete when part of the
  tree was never looked at.
- `foreign_hosts` lists hosts that appeared in the tool's output as a request target and are not the mirror (or, without a
  mirror, not one of the two public hosts). The module is then `failed` with `foreign_host`, even when the tool exited 0:
  a build that reaches somewhere else is not a resolution the report should rely on. Documentation links in the tools'
  help text are not hosts. At most 20 are listed.
- `stub_notes` (MS-07-F1) is a top-level list that exists only when a sibling stub had something to say: `{"path": the
  module's directory relative to `--source`, "coordinate": "group:artifact:version", "code": one of `shadowed_by_registry`,
  `stub_probe_limit`, `stub_probe_failed`}`, at most 200, the shadowed ones first. It is absent from a refused workspace.
  The readers ignore keys they do not know; the application shows a fixed sentence per code and never any other text.
  `stub_probe_failed` and `stub_probe_limit` mean the module could not be checked against the registry: the application
  shows the scan as not complete for them (MS-07-F1-F, R6), the scan itself still finishes.
- `mirror_host` is the host the run was allowed to reach. It is null only when the whole workspace was refused before a
  host was determined (an unusable mirror address, bad arguments).
- `reason` codes: `exit_code`, `foreign_host`, `tool_missing`, `timeout`, `budget_exhausted`, `no_output`,
  `invalid_arguments`, `tls_verification_disabled`, `insecure_mirror`, `invalid_mirror`, `credential_missing`,
  `credential_invalid`, `scope_invalid`, `scope_not_found`, `source_missing`, `workspace_too_large`,
  `mvn_dir_isolation_unverified`, `too_many_modules`, `invalid_path`, `result_too_large`, `internal_error`. Those that
  describe the whole workspace (everything from `invalid_arguments` to `source_missing`, `workspace_too_large`,
  `result_too_large` and `internal_error`) are top-level `reason`s; the rest are module reasons.
- The credential is in no field of this file, in no log line and in no argument or environment variable. Its value, and
  its URL-encoded, base64 and `Bearer` forms, are replaced by `[REDACTED]` in everything the sandbox writes.

The timeout covers the whole run, copy included. On expiry the tool's whole process group is killed (`SIGKILL`), the module is `timed_out`, and modules not yet started are `timed_out` with `budget_exhausted`. The tool's output is read on a thread of its own and for at most two seconds after the tool has ended: a process the build moved into a session of its own (`setsid`) keeps the pipe open, and the run no longer waits for it. That process lives until the init container ends.

Control characters and escape sequences are removed from every output line **before** the credential's forms are looked for, so a credential printed with one inside it is still replaced. A Maven coordinate (groupId, artifactId, version) must start with a letter, digit or underscore (`.` and `..` get no stub), and every stub path is checked with `realpath` to stay under the directory it is written to or removed from.

## What cannot be prevented

This image runs the repository's own build logic, and **that logic is code**.

- A Gradle build script, `buildSrc/`, an included build and a settings plugin run as soon as Gradle configures the build.
  A Maven extension or build plugin declared in a pom is downloaded and executed.
- The sandbox does not sandbox them. It bounds what they **reach**: the pod (no service account token, a read-only root
  file system, dropped capabilities, resource limits, a deadline, and an egress policy that allows the registry host and
  nothing else, see 07-2), a clean environment, a copy of the source, the single goal or task, and a repository address
  filter in the generated Gradle init script and Maven `settings.xml` (every repository is rewritten to the mirror).
- Build code can read what the sandbox generated for it: `settings.xml` and `init.gradle` (0600, in a 0700 directory
  that is removed afterwards) and the mounted credential directory. A malicious project can therefore **read the
  registry credential and send it to a host the network allows**. That is why the credential is a read-only token for
  the registry profile, why the egress policy matters more than anything in this file, and why the sandbox runs as its own
  container with nothing else mounted.
- Gradle repository rewriting covers repositories declared in the build. Code that opens its own connection is not
  rewritten; only the network policy stops it. `foreign_hosts` is how an attempt shows up when the tool logged it.

## .NET (MS-07N)

The `dotnet` tool runs with `--tool dotnet` (a Trivy-only scan) or `--tool auto --with-dotnet` (Dependency-Check and Trivy);
`--tool auto` alone is what it was before MS-07N. A module is a project file (`.csproj`, `.fsproj`, `.vbproj`); a solution
(`.sln`, `.slnx`) is a restore root. The run, in order:

1. Refuses the run (`internal_error`) when a `Directory.Build.*`, `*.rsp`, `NuGet.Config`, `global.json` or
   `Directory.Packages.props` sits in a directory above the copy (`/build`, `/`): MSBuild and NuGet would read it.
2. Removes every `Directory.Build.rsp` and `MSBuild.rsp` of the copy (`removed_response_files`) and passes
   `-noAutoResponse` as well (plan V3).
3. Reads every `NuGet.Config` of the copy (any case) with the standard library's event parser (no DTD, no entity, 2 MiB)
   and removes it (`removed_nuget_configs`). For each project directory it merges the configs as NuGet does (from the
   root down, `<clear/>`, `remove`, `disabledPackageSources`, NuGet's own nuget.org default) and maps every source to a
   registry profile: same host (and port), path under the profile's address without its `index.json`, the longest
   prefix winning. nuget.org is allowed without a profile only with `--nuget-public`; in feed mode (`--nuget-mirror`)
   every URL source is the one mirror. A folder source inside the copy stays a folder. A source that maps to nothing
   refuses that directory's projects: `unknown_feed: <host>` (decision K6). `packageSourceMapping` is carried over by
   source address; a pattern of a source no config defines is left out.
4. Writes one NuGet.Config (0600, in the 0700 `/build/.sandbox`): `<clear/>` everywhere, the mapped sources as
   `secops-nuget-<id>` / `secops-nuget-org`, `packageSourceCredentials` (Username, ClearTextPassword) from
   `nuget-<id>-username` and `nuget-<id>-secret` of `--credential-dir` (a profile with `nuget-<id>-secret` is Basic, one
   without is `none`), the mapping, and the packages folder `/build/nuget`. The same file is the user-level config
   (`HOME=/build/.sandbox`), because the MSBuild SDK resolver reads the configuration hierarchy, not `--configfile`.
   Both are removed when the run ends.
5. `global.json`: a pin an SDK of the image satisfies (asked with `dotnet --version` in its directory) stays; one none
   satisfies loses its `sdk` section (its `msbuild-sdks` stay) and is recorded (`sdk.pin_honoured: false`); `sdk.paths`
   (SDK 10: more places to look for an SDK, which could be the repository's own) is always removed.
6. Restores each solution in the scope, then each project no solution gave a lock file, one at a time:

   ```
   dotnet restore <sln or project> --configfile /build/.sandbox/nuget/NuGet.Config --disable-build-servers
       --verbosity minimal -nologo -noAutoResponse -nodeReuse:false -maxCpuCount:<container CPUs>
       -p:RestorePackagesPath=/build/nuget -p:RestorePackagesWithLockFile=true -p:RestoreUseStaticGraphEvaluation=false
       -p:RestoreNoHttpCache=true -p:RestoreIgnoreFailedSources=false -p:NuGetInteractive=false -p:NuGetAudit=false
       -p:RestoreLockedMode=false -p:RestoreSources=
   ```

   `RestoreNoHttpCache` is the property SDK 10's `--no-http-cache` forwards; SDK 8's CLI has no such flag, and the same
   command line must work whichever SDK a pin selects. `-noAutoResponse` is an MSBuild switch: `dotnet restore` passes
   unrecognised arguments on to MSBuild (SDK 8 and 10 source). There is no `--interactive` and no
   `--ignore-failed-sources`, and nothing builds: no target but the restore's.
   The environment is built from nothing: `HOME`/`DOTNET_CLI_HOME` the sandbox's directory, `NUGET_PACKAGES` and the HTTP
   and plugin caches in `/build`, `NUGET_PLUGIN_PATHS` / `NUGET_NETCORE_PLUGIN_PATHS` / `NUGET_CREDENTIALPROVIDERS_PATH`
   an empty directory, telemetry, first-run, dev certificate, workload resolver and MSBuild node reuse off,
   `DOTNET_GCHeapHardLimitPercent=0x46` (70 %), `NUGET_CERT_REVOCATION_MODE=offline`, no proxy variable.
7. A project is `resolved` when its restore ended with 0 (or, in a solution whose restore failed, wrote its own lock file
   and named no error of its own) and its lock file can be read; error codes give the reason (`NU1301`
   `source_unreachable`, `NU1100`-`NU1103` `package_not_found`, `NETSDK1045` and "compatible .NET SDK was not found"
   `sdk_incompatible`, `MSB4236`/`MSB4276` `msbuild_sdk_unresolved`, `NETSDK1147` `workload_missing`, otherwise
   `exit_code`; 0 without a lock file `lock_file_missing`). A host in the output that is no profile's, nuget.org's (when
   allowed) or a documentation host fails the projects of that restore (`foreign_host`).
8. Copies each lock file to `/build/deps/<project directory>/packages.lock.json` (`_root` for the source root; two projects
   in one directory each get `packages.<name>.lock.json` written first, so NuGet writes their own files, and the copies go
   to `/build/deps/<directory>/<project file>/`). A lock file the repository already had is not copied: Trivy reads it
   where it is. With `--meta-copy` the result is written there too (`/build/deps/resolve.json`, the only file of `/build`
   the Trivy container sees). At most 500 projects (`MAX_DOTNET_PROJECTS`); the rest are refused one by one.

resolve.json, for a run with the `dotnet` tool, has `tool_versions.dotnet` (the SDKs), `sdk` (`used`, `pinned`,
`pin_honoured`, `pins`), `nuget_sources` (`host`, `profile_id`: the profile id, `"public"` or null, `status`: `mapped`,
`unknown` or `disabled`; a folder source has `path` and a null `profile_id`), `restore_roots` (`path`, `projects`,
`exit_code`), `removed_response_files` and `removed_nuget_configs`; each `dotnet` module has `restore_hooks` (`file`,
`target`, `kind`: `target`, `unknown`, `exec`, `using_task` or `import`) and `target_frameworks` (the lock file's keys).
A Maven or Gradle run has none of these keys.

### What runs and what cannot be prevented (.NET)

- `dotnet restore` evaluates every project with MSBuild, and **MSBuild evaluation is code**: the project file, every
  `Directory.Build.props/targets` above it, what they import, and the MSBuild SDKs a project names (an SDK package such as
  `Aspire.AppHost.Sdk` is downloaded from the feed and imported during evaluation).
- Targets hooked to the restore run (`BeforeTargets`/`AfterTargets` naming a restore target, a redefined restore target,
  a `<restore target>DependsOn` property). Decision K1 (a): they run inside the sandbox and are listed per project in
  `restore_hooks`; a hook named through a property is `unknown`, an `Exec` inside a hook is `exec`, any `UsingTask` is
  `using_task`, an `Import` that leaves the copy and the packages folder is `import`. The listing is read statically and
  is not complete: a property-valued import is not followed. `Build`, `BeforeBuild` and `Publish` hooks do not run.
- A package's own `build/*.props|targets` are imported in later evaluations (the second pass, `obj/*.nuget.g.targets`);
  they are listed when they hook the restore. `install.ps1`/`init.ps1` never run (NuGet does not run them for
  PackageReference).
- A project file that sets `RestoreSources` cannot add a source (the empty global property wins); one that sets
  `RestoreAdditionalProjectSources` or a fallback folder can (the SDK uses them itself), and is named in the log. Its
  address gets no credential (NuGet sends one only to the source of that name) and the pod's network reaches only the
  profiles' hosts.
- Build code can read the generated NuGet.Config while dotnet runs, and with it the feed credential. As for Maven and
  Gradle, the egress policy and a read-only feed token are what bound that.
- NuGet's package signature verification is the SDK's default (on, on Linux, since .NET 8); revocation is checked
  offline, because the network reaches only the feeds.

## Building and testing

The image is built for `linux/amd64` only (the pinned digests are those of the amd64 files; the build stops on any other
architecture):

```bash
docker build --platform linux/amd64 -t scan-build-sandbox:dev scan-build-sandbox
docker run --rm --platform linux/amd64 scan-build-sandbox:dev --help
```

Tests, which need PostgreSQL like every other test of this repository (`TEST_DATABASE_URL`):

```bash
poetry run python -m pytest tests/test_sec_02_scan_runner_checksums.py \
  tests/test_manual_scan_07_sandbox_entrypoint.py tests/test_manual_scan_07_resolve_contract.py -q -n 2 --dist loadfile -p no:cacheprovider
```

`tests/test_manual_scan_07_sandbox_entrypoint.py` runs `sandbox.py` against a local fake registry and, when `mvn` and
`gradle` are on the `PATH`, against the real tools (those tests skip without them). The first run downloads some plugins
through a cache directory and takes several minutes. `tests/test_sec_02_scan_runner_checksums.py` reads this
`Dockerfile` with the rules of `scan-runner/Dockerfile`.

## Bumping a tool version

The Dockerfile pins three downloads. Each has a version ARG and, right after it, the SHA-256 of the exact linux/amd64 file
the build fetches; the build checks it with `sha256sum --check` before unpacking. A version and its digest change
together, in one commit. Never take a digest from the file you are about to check, and never fetch a checksums file during
the build. The commands need `curl`, `gpg` and `sha256sum`; set `V` to the new version.

- **Temurin JDK 17** (`TEMURIN_SHA256`; the version is `TEMURIN_VERSION` plus `TEMURIN_BUILD`, as in `17.0.20.1+1`).
  Adoptium publishes `<file>.sha256.txt` and a detached GPG signature next to the file. The 2026-10-10 digest was taken
  from the published `.sha256.txt` and equals the digest of the downloaded file. **The signature of the current pin was
  verified on 2026-10-16** (MS-07-F1-F2): `gpg --verify` reported "Good signature" from `Adoptium GPG Key (DEB/RPM Signing
  Key)`, primary fingerprint `3B04 D753 C905 0D9A 5D34 3F39 843C 48A5 65F8 F04B`, on a file whose SHA-256 equals the pinned
  `TEMURIN_SHA256`. `keyserver.ubuntu.com` was unreachable that day (`No route to host`) and `keys.openpgp.org` returns the
  key without a user ID, which gpg refuses to use; the key came from
  `https://packages.adoptium.net/artifactory/api/gpg/key/public` instead, and what makes it trustworthy is that its
  fingerprint is the pinned one (`gpg --show-keys --fingerprint` before importing). Verify the next bump the same way:

  ```bash
  V=17.0.20.1; B=1
  base="https://github.com/adoptium/temurin17-binaries/releases/download/jdk-${V}%2B${B}"
  f="OpenJDK17U-jdk_x64_linux_hotspot_${V}_${B}.tar.gz"
  curl -fsSL -O "$base/$f" -O "$base/$f.sig" -O "$base/$f.sha256.txt"
  export GNUPGHOME="$(mktemp -d)"
  gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys 3B04D753C9050D9A5D343F39843C48A565F8F04B
  # key server unreachable: curl -fsSL -o adoptium.key https://packages.adoptium.net/artifactory/api/gpg/key/public
  #   gpg --show-keys --fingerprint adoptium.key   # must show 3B04 D753 ... F04B; then: gpg --import adoptium.key
  gpg --verify "$f.sig" "$f"        # "Good signature"
  sha256sum "$f"; cat "$f.sha256.txt"   # both must agree
  ```

- **Maven** (`MAVEN_SHA256`): Apache publishes a SHA-512 and a GPG signature (`.asc`); the digest in the Dockerfile is
  the SHA-256 of the file whose signature verified.

  ```bash
  V=3.9.16
  base="https://archive.apache.org/dist/maven/maven-3/$V/binaries"
  curl -fsSL -O "$base/apache-maven-$V-bin.tar.gz" -O "$base/apache-maven-$V-bin.tar.gz.asc" \
    -O "$base/apache-maven-$V-bin.tar.gz.sha512"
  curl -fsSL -o KEYS https://downloads.apache.org/maven/KEYS
  export GNUPGHOME="$(mktemp -d)"; gpg --import KEYS
  gpg --verify "apache-maven-$V-bin.tar.gz.asc" "apache-maven-$V-bin.tar.gz"  # "Good signature"; fingerprint 84789D24DF77A32433CE1F079EB80E92EB2135B1 for 3.9.16
  echo "$(cat apache-maven-$V-bin.tar.gz.sha512)  apache-maven-$V-bin.tar.gz" | sha512sum --check -
  sha256sum "apache-maven-$V-bin.tar.gz"
  ```

- **.NET SDKs** (`DOTNET_SDK_8_SHA256`, `DOTNET_SDK_9_SHA256`, `DOTNET_SDK_10_SHA256`): .NET servicing releases come
  on the second Tuesday of the month, usually all channels on the same day; bump the three together. The version is the
  channel's `latest-sdk`. Microsoft publishes a SHA-512 per file in the channel's `releases.json`; the Dockerfile keeps
  the SHA-256 of the file whose SHA-512 matched it. Run `dotnet --list-sdks` in the built image afterwards. .NET 8 (LTS)
  and .NET 9 (STS) leave support on 2026-11-10; from then on their SDKs get no fixes (see the plan, section 4).

  ```bash
  C=10.0   # then 9.0 and 8.0
  curl -fsSL -o releases.json "https://builds.dotnet.microsoft.com/dotnet/release-metadata/$C/releases.json"
  python3 -c 'import json;r=json.load(open("releases.json"))["releases"][0];f=[x for x in r["sdk"]["files"] if x["name"]=="dotnet-sdk-linux-x64.tar.gz"][0];print(r["sdk"]["version"],f["url"],f["hash"])'
  curl -fsSL -o sdk.tar.gz "<url printed above>"
  echo "<sha512 printed above>  sdk.tar.gz" | sha512sum --check -
  sha256sum sdk.tar.gz          # the DOTNET_SDK_<major>_SHA256 value
  ```

- **Gradle** (`GRADLE_SHA256`): Gradle publishes the SHA-256 of each distribution next to it and in
  `https://services.gradle.org/versions/all`; the two must agree with the file.

  ```bash
  V=8.14.6
  curl -fsSL -O "https://services.gradle.org/distributions/gradle-$V-bin.zip" \
    -O "https://services.gradle.org/distributions/gradle-$V-bin.zip.sha256"
  cat "gradle-$V-bin.zip.sha256"; sha256sum "gradle-$V-bin.zip"   # both must agree
  curl -fsSL https://services.gradle.org/versions/all | grep -A12 "\"version\" *: *\"$V\"" | grep checksum
  ```

After a bump, run the tests above and the two commands under "Building and testing". A Maven or Gradle major version
changes behaviour the sandbox depends on (the `.mvn/` lookup, init script APIs): read the tests' failures before pinning.
The maven-dependency-plugin version is pinned in `sandbox.py` (`DEPENDENCY_GOAL`), not in the Dockerfile; a bump of it
is a source change with a test run.

After a bump the third-party notice is stale too (PROD-02-F2-5): the Java archives in `/opt/maven/lib` and `/opt/gradle/lib`
change with the version. Build the image, then read it again with Syft and rewrite the inventory and the notice:

```bash
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock anchore/syft:v1.52.0 docker:<image> -q -o syft-json > sandbox.syft.json
python scripts/sandbox_jars_from_syft.py sandbox.syft.json <image id>   # rewrites third_party/sandbox_jars.json
# update "jar_notes" and "jdk_legal_notes" in third_party/manifest.json if a non-Apache archive or a JDK note appeared
python scripts/third_party_notices.py sandbox        # rewrites scan-build-sandbox/notices/
```

`tests/test_prod_02_f2_third_party_notices.py` fails while the checked-in notice differs from what the inputs give.

## Bumping the base image

The base image is the same `debian:bookworm-slim` that `scan-runner/Dockerfile` uses, pinned by the digest of its
multi-arch index. Keep both files on the same digest (a test checks that they match). Read the new digest, then replace it
in both Dockerfiles in one commit:

```bash
docker buildx imagetools inspect debian:bookworm-slim   # the "Digest:" of the index, not of one platform
```

Docker pulls by digest and ignores the tag while one is present. Do not add a `# syntax=` directive (it would pull a
BuildKit frontend by tag at build time).
