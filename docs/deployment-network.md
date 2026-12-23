# Network access: air-gapped and connected installations

The application is built to run without internet access. Nothing it does reaches another host until an
administrator turns that path on or configures its address. An installation with internet access turns on
only the paths it wants, one by one.

**Integrations › Connected features** (`/config/connected-features`) lists every path, whether it is on now, where it
goes, and the page of the setting that controls it. This document describes the two ways to install. That page
is the live list of paths.

## Scenario A: air-gapped (the default)

A fresh installation starts here. Connected features shows every path as *Off*, *Not configured* or *When tested*;
none shows *On*.

### Threat intelligence, uploaded by hand

Upload each file under **Vuln intelligence** (`/config/vuln-intel`). The daily downloads stay off.

| Data | File to bring in | Used for |
|---|---|---|
| EPSS scores | `epss_scores-current.csv.gz` from FIRST | exploit prediction in priority scores |
| CISA KEV catalog | `known_exploited_vulnerabilities.json` | "known exploited" risk level |
| OSV advisories | `<Ecosystem>/all.zip` from the OSV bucket (npm, PyPI, Maven, NuGet, Go) | advisory matching, package verdicts |

Refresh them on your own schedule. Stale data is not an error; it just means newer CVEs are not scored.

**Feed package.** One signed *feed package* can bring in all of that at once: a zip (at most 1 GiB; an ingress in
front of the application must allow a body that size) holding `manifest.json`, its `manifest.json.minisig` signature
and the files the manifest lists: the CISA KEV catalog, OSV advisories per ecosystem, the GitHub Advisory Database
(reviewed advisories), the package content index and the EPSS scores, with each source and its licence in
`attribution.json`. Upload it under **Vuln intelligence > Intel feed** (`/config/vuln-intel`); the card shows what is
applied and how current each section is. Before anything is read, the application checks the manifest's Ed25519
signature against the keys built into the release, then every file's size and SHA-256 against that signed manifest. A
package with a bad or unknown signature, an expired manifest, a sequence number not above the applied one, or a delta
without its snapshot is refused, recorded as a failed attempt, and changes no data; *Allow an older package* on the
form is the audited way back. Apply a snapshot first and then the latest delta, so at most two uploads catch an
installation up. Only the ecosystems chosen under Settings › Advisory are applied. This version ships no feed signing
key yet and refuses every package until a release that includes it. The daily download of the same package is off
until you turn it on (Scenario B). The format is `docs/intel-feed-format.md`.

**Licence.** The same card holds the licence: a signed file, checked offline and installed by an admin, that an
installation with a licence (or one whose deployment requires it) depends on for the feed and for AI review. Without
internet access you install it, and every renewal of it, by hand (*The licence*, under Scenario B).

### The package content check, without the internet

The package content check compares two artifacts' file lists: the flagged package at its exact version, and the
advisory's package at a version inside the advisory's range. A finding whose artifact carries none of the advisory
package's code can be marked false positive (*Mark false positive when the artifact carries none of the advisory
package's code*, `ADV_CONTENT_AUTO_DISMISS_ENABLED`, a separate switch that works the same offline). The internet is
one source of those lists, never the only one. For each list the check reads, in this order, and stops at the first
that has it:

1. **The stored index**: the lists already in the database. A content index package fills it (below); so does every
   earlier download.
2. **A package registry profile** whose route matches the package (*Package registries*,
   `/config/package-registries`), pointing at your own mirror.
3. **The public registries** (Maven Central, PyPI, npm), for a package no route matches, and only while *Download
   packages from public registries* (`ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED`) is on. It is off by default, and it is the
   only part of the check that leaves the network. While the intel feed is on this step is closed whatever the
   switch holds (INT-09 part 4): the checks read steps 1 and 2 only, and a package they do not have stays undecided.

Air-gapped: turn on *Check package content* (`ADV_CONTENT_CHECK_ENABLED`) under **Settings › Advisory**, leave the
download off, and fill steps 1 and 2:

- **A content index package** is a zip with `content-index/versions/<ecosystem>.jsonl.gz` and
  `content-index/paths/<ecosystem>.jsonl.gz` (maven, pypi, npm). Upload it under **Settings › Advisory** (Content
  index). A feed package's `content-index` section is applied the same way (the feed package, above). A list already
  stored from a download is kept; a failed earlier read is replaced. An empty Maven list counts as "no code" only when
  its line says `"resources": false`, and a Maven coordinate with no jar is decided from the line's optional `pom_kind`
  (`docs/intel-feed-format.md`, section 3).
- **Registry profiles** for your own Maven, PyPI or npm mirror. **Connected features** lists them as *Package
  registry profiles* (*Not configured* until an enabled profile has a route, *On* while the content check or the No-Fix
  check is on).

A package none of these knows does not close anything. The finding stays undecided, no failure is recorded for it, and
every daily pass asks again, so an index loaded later, a profile added later, or the download turned on later is used
from the next pass. Where the answers came from is on the finding and in the counts:

- On the finding (*Content check*), each compared package says where its lists were read from (*Public registry*,
  *Intel feed*, *Registry profile*), and a package nothing local lists says *no local index for this package* (or *for
  this artifact*, when the flagged package itself is the one missing).
- On the **Advisory mismatch** view, the dry run splits *Undecided* by cause (*No local index*, *Could not be read*,
  *Not comparable*) and counts the findings it would close, and the ones that got an answer but stay open, by the
  farthest source any of their lists came from. A finding checked before the source was recorded is counted as *Not
  recorded*. This is where an installation without internet sees what it misses.
- On **Settings › Advisory**, the Content index card counts the stored path lists by source, and the line beside the
  dry run says how many findings are undecided for want of an index.

Nothing else in the check changes offline: only a finding whose artifact carries none of the code is closed, and every
other condition holds (never a KEV or urgent finding, nothing a person decided, advisory data no more than 7 days
old). A list from your own registry or the feed counts the same as one from the internet.

### Scanning without the internet

Manual scans (Settings › Scans) need two volumes in the runner namespace. Without them the scanners download their
data at scan time.

- **Semgrep rules**: set *Local Semgrep rules* (`MANUAL_SCAN_SEMGREP_RULES_VOLUME`) to `configmap/<name>` or
  `pvc/<name>` holding your rule files. Semgrep then reads only those rules and never contacts the Semgrep Registry.
  The registry's own rule sets may not be redistributed (Semgrep Rules License v1.0), so bring rules you are allowed
  to use.
- **Trivy and OSV-Scanner databases**: set *Offline scanner databases* (`MANUAL_SCAN_SCANNER_DB_VOLUME`) to
  `pvc/<name>`. The PVC must hold:
  - `trivy/db/{trivy.db,metadata.json}`
  - `trivy/java-db/{trivy-java.db,metadata.json}`
  - `osv/osv-scalibr/<ecosystem>/all.zip`

  The directory is `osv-scalibr`, not the `osv-scanner` that OSV-Scanner's own documentation names: the runner
  image's OSV-Scanner 2.6.0 loads its offline databases from `osv-scalibr/` and reports "no offline version of the OSV
  database is available" for files under `osv-scanner/`.

  Fill the Trivy part on a connected machine (for example `trivy --download-db-only` or
  `oras pull ghcr.io/aquasecurity/trivy-db:2`) and carry it in. Fill the OSV-Scanner part from a feed package (below),
  or with `osv-scanner --offline-vulnerabilities --download-offline-databases` run with
  `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=<volume>/osv`, which writes the same layout. Keeping the volume current is the
  installation's job. The scan readiness panel warns when the database a scan used was more than 7 days old.

  **The value, and what a scan does with it.** Write `pvc/scanner-db` (the claim of the K8S-1 scanner data updater;
  any `pvc/<name>` works). The scan Job mounts the claim read-only and only through five directories (`osv`,
  `trivy/db`, `trivy/java-db`, `depcheck`, and in feed mode `maven` for Trivy; `admission_violations` refuses any other
  `subPath` and a writable claim or mount). **The scan does not download databases**: Trivy runs with `--skip-db-update`, `--skip-java-db-update` and
  `--offline-scan`, with the intel feed on or off. In feed mode the volume is what keeps the databases current, and
  only the installation's updater writes to it.

  **Filling the OSV-Scanner part from a feed package.** The feed's OSV dumps are the files OSV-Scanner reads, so they
  go onto the volume as they are. The script is `export_scanner_db.py` of the feed producer; this repository carries an unchanged copy under
  `scan-runner/vendor/scripts/intel_feed/` (it is also in the runner image, under `/opt/scan-runner/vendor/scripts/intel_feed/`). It needs only
  Python (the runner image also has the `cryptography` package that `--pub` uses). Run it on any machine that has the volume mounted read-write: a one-off pod of the runner image that
  mounts the claim (the application's own pods do not), or the host that holds its storage:

      python scan-runner/vendor/scripts/intel_feed/export_scanner_db.py feed-1050.zip /mnt/scanner-db --pub feed.pub

  - The second argument is the root of the claim, the directory that holds `osv/` and `trivy/`. It must already
    exist: the script does not create it, so a wrong path cannot fill the wrong disk.
  - **Before you turn feed mode on (Maven POM repository, INT-09-MVN-B):** a feed-mode scan Job mounts the volume's
    `maven` subPath read-only, and a pod whose subPath is missing does not start (the Trivy container stays in
    `CreateContainerConfigError` and the scan hangs until the Job times out). After a successful export the script makes
    an empty `<volume>/maven/` when nothing is there (`--no-maven-directory` skips it); the scanner data updater replaces
    an empty directory with its generation link when it runs, and leaves a directory with content alone. A volume filled
    before this change, or never touched by the updater, needs the updater (or this script) run once first.
  - It writes `osv/osv-scalibr/<ecosystem>/all.zip` for every ecosystem the package lays out (`--ecosystems npm,PyPI`
    picks some). Every file is checked against the size and SHA-256 in the package's manifest, and is a zip, before the
    first one is moved into place, so a damaged or missing file leaves the volume as it was. Files it does not write,
    Trivy's databases and other ecosystems, stay.
  - `--pub` is the feed's public key file and is required: the script checks the manifest's signature with it (this
    needs the Python package `cryptography`) before it reads any file, and refuses to run without it. There is a
    `--unsigned-test-only` flag for tests; do not use it on a real volume.
  - Use a **snapshot** package, as the zip the upload form takes or as a package directory. A delta points at its
    snapshot's dumps and does not carry them, so on its own the volume is as current as the newest snapshot, not the
    newest delta. To keep it a day old at most, run the script every day with the snapshot and the newest delta:

        python scan-runner/vendor/scripts/intel_feed/export_scanner_db.py feed-1050.zip /mnt/scanner-db --pub feed.pub --delta feed-1057.zip

    It merges the delta's OSV records into the snapshot's dumps (a changed record replaces the snapshot's, a withdrawn
    one is dropped, a new one is added), checks both packages' signatures first, and refuses a delta that was not built
    on that snapshot. The new file replaces the old one by an atomic rename, so a scan under way keeps reading the old
    one. Keep the snapshot package on disk; it is the base of every later delta until the next snapshot. The volume needs
    room for one merged dump next to the old one (the largest ecosystem's, a few hundred MB).
  - Each file gets the date of its own dump as its modification time (the snapshot's date for that ecosystem, else the
    package's): OSV's own files carry no date, and that time is the database date the scan readiness panel shows. The
    summary the script prints reports the oldest dump's date. A package with no usable date, an expired package and a
    package older than what the volume already holds are **refused**; the flags `--allow-undated`, `--allow-expired` and
    `--allow-older` override one each and are for recovery only. The script also removes `*.tmp` files an older version
    left under `osv/` and says so. When the newest package applied under *Vuln intelligence > Intel
    feed* carries newer OSV data than the database the last OSV-Scanner scan used, the panel says so and names the
    script; run it again with that package. The note is advice only and never blocks a scan.
  - Leave room on the volume for the new files next to the old ones: they are all copied in before any is replaced.
- **Build-based dependency scans** (Dependency-Check) read their database from the same volume, in `depcheck/`, and
  run with every network switch off once the volume is set (INT-09 part 9). Fill `depcheck/feed/` with
  `scan-runner/vendor/scripts/intel_feed/export_scanner_db.py --depcheck` and let the Dependency-Check updater build `depcheck/data/`
  before you switch them on: with an empty `depcheck/` the scan fails instead of downloading (`run-scanner` copies
  `depcheck/data` to `/tmp/depcheck-data` and does not start Dependency-Check when there is no database or it was built
  by another version than the image's; the scan page says which). The export keeps `depcheck/feed/feed-manifest.json`
  (sequence, the snapshot whose yearly files the volume holds, the NVD date and a SHA-256 for every file): the updater
  refuses a feed that does not match it, a delta is exported only over the snapshot it names, and a package older than
  the volume's data is refused unless `--allow-older`. Leave **image scans** (which pull the image) off, unless images
  come from a registry inside your network.

### Scanning while the intel feed is on

With the intel feed on (`INTEL_FEED_ENABLED`, the feed address and the licence key all set) the runner takes what
scanners need from the feed and from your volumes, and the application tells you where it still reaches out. Settings
> Scans and the scan readiness panel show each point below.

| Scanner data | In feed mode |
|---|---|
| OSV-Scanner database | **Needs the offline volume** (`MANUAL_SCAN_SCANNER_DB_VOLUME`, filled with `scan-runner/vendor/scripts/intel_feed/export_scanner_db.py`). Without it the readiness row is *Blocked* and a scan with OSV-Scanner is refused with a sentence, because it would query `osv.dev`. Take OSV-Scanner out of *Scanners* to run without it. |
| Semgrep rules | The **bundled open rules** run, plus your own rules volume if you set one. Nothing is fetched from the Semgrep Registry. Writing a Registry pack in *Semgrep rule set* (`MANUAL_SCAN_SEMGREP_RULESET`) is an explicit administrator choice: it works, readiness warns, and Connected features shows the row as on. The Semgrep Rules License does not let the feed carry those rules. |
| Grype database | **Not available while the feed is on.** Grype (when `Grype` is among the enabled scanners) downloads its database (218 MB, 3.5 GiB unpacked) from `grype.anchore.io` (port 443) at the start of every scan, into a pod volume of its own, and has no offline source yet (reading it from the scanner database volume is a later part). While the feed is on, or while `MANUAL_SCAN_SCANNER_DB_VOLUME` is set, a scan that selects Grype is refused with a sentence and nothing is downloaded. With the feed off and no volume the runner needs egress to `grype.anchore.io` on 443 (and Grype's update check, `toolbox-data.anchore.io`, is switched off with `GRYPE_CHECK_FOR_APP_UPDATE=false`). |
| Trivy databases | **Outside the feed for now.** Trivy still downloads from `ghcr.io` / `mirror.gcr.io` until the terms for redistributing the databases are settled (INT-07-F2). A mirror (*Trivy database mirror*) or the offline volume replaces the download; once the terms allow it, the mirror can be the intel feed's own registry (below). |
| Version checks, telemetry and package lookups | **Switched off.** Trivy runs with `--skip-version-check`, `--disable-telemetry` and `--offline-scan` (no `check.trivy.dev`, no Maven Central lookups). The first two, and Syft's update check (`SYFT_CHECK_FOR_APP_UPDATE=false`), are on in every run, feed mode or not; `--offline-scan` is feed mode only (and with the offline volume). **Without Maven Central, a Maven project whose dependency versions come from a parent POM or an imported BOM (for example `spring-boot-starter-parent`) resolves almost none of its dependencies and Trivy reports no findings for it; the transitive dependencies of explicitly versioned dependencies are missed as well.** Measured on Trivy 0.74.0, 2026-10-16. The runner counts Trivy's `[pom] Dependency version cannot be determined` warning and the scan page marks that scanner's result incomplete, with the count, instead of showing it as a clean scan. In feed mode the updater also keeps a Maven POM repository on the scanner database volume (`maven`: POM files only, for the parents and BOMs you list in the updater's `MAVEN_POM_SEEDS`, downloaded from Maven Central or `MAVEN_REPOSITORY_URL` by the updater, never by a scan) and the filesystem Trivy container reads it as its local Maven repository; with the parent or BOM in it the scan resolves as it would online. A version that is not in it is still marked incomplete, and the scan page then lists the parents and BOMs the repository lacks so an administrator can add them to `MAVEN_POM_SEEDS` by hand (the application writes no ConfigMap; the updater pod needs egress to the Maven host) (measured in INT-09). Syft with `SYFT_CHECK_FOR_APP_UPDATE=false` (no `toolbox-data.anchore.io`), so besides the Trivy database (above) no scanner asks another address. Checked on the versions the runner image pins (Trivy 0.77.0 flags, notification check and `[pom]` warning re-verified against `v0.77.0` source; Syft 1.52.0). With the feed off the scanners are started as before. |
| Dependency-Check, build-based SCA | **Needs the scanner database volume and your own Maven registry profile.** The feed's `nvd-datafeed`, `retirejs` and `dc-suppressions` sections go into the volume's `depcheck/feed/` (`scan-runner/vendor/scripts/intel_feed/export_scanner_db.py --depcheck`); the Dependency-Check updater (a CronJob on the runner image, INT-09 part 9) builds the database in `depcheck/data/` from them. The scan mounts `depcheck/` read-only and runs with `--noupdate`, Central, OSS Index, the npm, Yarn and pnpm audits and the version check off, and no address on its command line. Without the volume, or without an enabled Maven registry profile that is not public Maven Central (*Package Registries*; the build resolves its dependencies there), the readiness row is *Blocked*, *Build-required SCA* cannot be switched on, and a scan that needs it is refused with a sentence. A database older than 30 days at the last scan is a readiness warning; the scan still runs. |
| Image scans | Pull the customer's own image from the customer's registry: outside the feed by nature. |

**The intel feed's registry (INT-08).** The feed service also answers as an OCI registry on the feed address' host
(`/v2/`): the runner image (`secops-center/scan-runner`) and, once the terms for redistributing them are settled
(INT-07-F2), Trivy's databases (`aquasecurity/trivy-db`, `aquasecurity/trivy-java-db`). It is the same host, the same
licence key and the same licence check as the feed download; there is no address of its own to set, and nothing points
there unless you write it into a setting. Customer steps: [feed-registry-setup.md](feed-registry-setup.md).

- **Runner image.** The kubelet pulls it with the runner ServiceAccount's `imagePullSecrets`, which the installation
  sets (`kubectl patch serviceaccount`); the Job manifest does not change. `MANUAL_SCAN_AGENT_IMAGE` names
  `<feed host>/secops-center/scan-runner`, pinned by the digest the intel feed card's *Approve* writes.
- **Trivy's login.** Set *Feed credential Secret* (`MANUAL_SCAN_FEED_CREDENTIAL_SECRET`) to the name of the same
  `kubernetes.io/dockerconfigjson` Secret in the runner namespace (`MANUAL_SCAN_NAMESPACE`, which has no default and must be set). While the feed is on and
  *Trivy database mirror* (`MANUAL_SCAN_TRIVY_DB_REPOSITORY`) is on the feed's host, the Job mounts only the Secret's
  `.dockerconfigjson` key, read-only (mode 0440), as `/etc/feed-registry/config.json` in the filesystem Trivy
  container, and sets `DOCKER_CONFIG=/etc/feed-registry`. No other container gets it, no environment variable names a
  Secret and no argument carries a credential; the application's admission check refuses any other shape. The
  application never reads the Secret and never copies the licence key into one. The name is frozen into the scan when
  it is queued. With no mirror, a mirror on another host or the offline volume, the Secret is not used. An image scan
  never gets the login, because it pulls images from any registry: while the feed is on and the Trivy database comes
  only from the feed's registry (that mirror, this Secret and no offline volume), an image scan is refused with a
  sentence; the offline volume, or no Secret, lets it run.
- **Trivy's configuration file.** While the feed is on, every filesystem Trivy run (with this login or without, with a
  mirror, the offline volume or `ghcr.io`) runs with `--config /dev/null`, so a `trivy.yaml` in the scanned repository
  cannot set options (a registry, a server) for it; the repository's `.trivyignore` is still read.
- **Trivy timeout.** Trivy downloads its databases on every scan, and the download counts against its `--timeout`
  (5 minutes by default; the Java database is about 1 GB). *Trivy timeout* (`MANUAL_SCAN_TRIVY_TIMEOUT`, such as
  `15m`) passes `--timeout`; empty keeps Trivy's default and the Job's arguments as they were.
- **Readiness.** The *Intel feed registry* row appears while the runner image or Trivy's mirror is on the feed's
  host. With the feed on, the application asks the registry for a pull token with its own licence key (one
  `GET /v2/token`, at most every five minutes): a token is *Ready*; a licence that is not active (402), a key that
  is not accepted (401) or no answer is a *Warning*, never *Blocked*, because images already on the nodes and the
  offline volume keep working. With Trivy's databases from the registry, an empty *Trivy timeout* or *Feed credential
  Secret* is a warning too. The row cannot tell whether the Secret in the runner namespace holds the same key, or
  whether the runner ServiceAccount names it (reading ServiceAccounts needs RBAC the dispatcher does not have).
- **Diagnostics.** A runner image that cannot be pulled says to check the feed licence too, and a Trivy run whose
  last output shows the registry's 402 or 401 gets a fixed sentence for it.
- **Do not rotate the licence key in the Secret while the licence is inactive.** A node may check a new or changed
  credential with the registry before it uses an image it already has (`KubeletEnsureSecretPulledImages`), and the
  registry refuses it.

When the feed names a newer Trivy database than the one the last scan used, the readiness row adds a note (advice
only, one hour of tolerance for the image build).

### The build sandbox (Maven and Gradle dependencies)

Build-required SCA (Dependency-Check on a Maven or Gradle project) first resolves the project's dependencies in a
**build sandbox**: an init container called `build-sandbox` in the scan's own pod, running its own image
(`MANUAL_SCAN_BUILD_IMAGE`, the `scan-build-sandbox` image pinned by digest), right before Dependency-Check. It is off
in every installation until an administrator switches *Build-required SCA* on, which needs that image first.

**It runs repository code.** A Gradle build script, `buildSrc` and settings plugins run while Gradle configures the
build; Maven build extensions load even for the single `copy-dependencies` goal the sandbox calls. The sandbox never
runs a wrapper (`mvnw`, `gradlew`) and never reads the repository's `.mvn/` directory, but it cannot keep the build's
own code from running. What that code can reach is what the pod can reach, so the network policy matters here more
than anywhere else in the runner.

What the sandbox gets:

- a read-only view of the cloned source (it copies it into its own `/build` volume first), its own `/build` emptyDir
  (`MANUAL_SCAN_BUILD_SIZE_LIMIT`, 4Gi by default) and its own `/tmp`; no clone credential, no callback credential, no
  scanner database and not the scanners' shared `/tmp`;
- the registry credential of the Maven registry profile it resolves through, and only that, as files in
  `/var/run/secrets/secops-build-registry` (a Secret written for the attempt, `secops-build-registry-<job>-<attempt>`,
  mode 0400, deleted with the attempt's other Secrets). The address, the authentication type and a custom header's
  name are plain arguments; the credential is never an argument, an environment value, part of the scan's stored
  configuration or a log line the application keeps.

Where it resolves from:

| Installation | Registry |
|---|---|
| A Maven profile of your own under *Package Registries* (the first enabled `maven` profile that is not public Maven Central) | That profile only. Maven's `settings.xml` mirrors every repository to it and Gradle's repositories are replaced by it. It must be `https` with TLS verification on; another profile is refused with a sentence and readiness is *Blocked*. |
| Intel feed on, no profile of your own | Refused: Build-required SCA cannot be switched on and a scan with Dependency-Check is refused (the build would leave the feed). |
| Intel feed off, no profile of your own | Public Maven Central (`https://repo.maven.apache.org/maven2/`). Readiness warns and advises a mirror. |

**The pod's network.** NetworkPolicy applies to a pod, not to one of its containers, so the sandbox shares the pod's
egress with the checkout, the scanners and the uploader. The application labels a pod that has a build sandbox with
`secops.io/build-sandbox: "true"` and `secops.io/build-registry: build-registry-<profile id>`, where the id is the
profile's database id under *Package Registries* (`build-registry-7`), never its name: a name is free text and two names
can differ in characters a label cannot carry. The fixed label `maven-central` is the **no-profile** case only (intel feed
off, no profile of your own); no profile can produce it. **Installation overlays are keyed by id**: write one overlay per
profile id, and re-key it if a profile is deleted and created again (the new profile has a new id). The installation
narrows that pod:

```yaml
# 1. The existing public HTTPS policy no longer selects build pods.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: scan-runner-public-https
  namespace: scan-runner
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/component: scan-runner
    matchExpressions:
      - {key: secops.io/build-sandbox, operator: DoesNotExist}
  # policyTypes and egress unchanged
---
# 2. A build pod reaches its registry (and the SCM host its checkout clones from), nothing else.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: scan-runner-build-registry-7        # the profile's id
  namespace: scan-runner
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/component: scan-runner
      secops.io/build-registry: build-registry-7
  policyTypes: ["Egress"]
  egress:
    - to:
        - ipBlock: {cidr: 10.20.30.40/32}      # the registry profile's host
        - ipBlock: {cidr: 10.20.30.50/32}      # the SCM host the checkout clones from
      ports:
        - {protocol: TCP, port: 443}
```

With the intel feed off and no profile (`secops.io/build-registry: maven-central`) the build pod needs public HTTPS
for Maven Central: give that label its own copy of the public HTTPS policy rather than dropping the `DoesNotExist`
line. A CNI with FQDN policies (Cilium `toFQDNs`) can name the registry's host instead of its CIDR.

**What stays reachable, and why it is acceptable.** DNS, and the application's callback address (port 5000) with the
rest of the pod: repository code in the sandbox can send requests there, but without credentials: the callback needs
the job's own credential, which only the uploader has, and the application's unauthenticated surface is the sign-in,
the callback and the health check, behind the rate limiter. The SCM host is reachable for the checkout; its
credential exists only in the checkout container and is not in `.git/config`. The application cannot read the
cluster's NetworkPolicies: the *Build sandbox* readiness row reminds of them, it cannot check them.

### Private image registries (Trivy Image)

A `Trivy Image` scan reaches the registry its image is on. A registry on the public internet is reached through the
public HTTPS policy. A registry on a private address (RFC 1918, a VPN, an address inside the cluster) is not: add an
image registry profile under *Package Registries* (MS-07C; login and Secret in `docs/manual-scan-runner-runbook.md`,
"Private image registries"). The application labels the scan's pod `secops.io/image-registry: image-registry-<profile id>`
(the id, never the name), and the installation allows that label egress to the registry's address and port with one
policy per profile id. The policy comes from a NetworkPolicy template in the maintainers' cluster drafts (not part of this repository;
not applied by the application; cluster steps in the runbook). Without it the scan fails and the page says the registry did not serve the image.

### Services inside your network

These work as usual when their address points at an internal host: Keycloak (sign-in), GitLab (projects, files,
issues, scan sources), the mail server, SIEM forwarding, Jira or Azure DevOps Server, the Kubernetes API, and
**package registry profiles** (the Package registries page, `/config/package-registries`) pointing at your own Maven, PyPI, npm or NuGet
mirror. With a mirror profile, the No-Fix release check and the package content check work without the internet.
Connected features shows them as one row, *Package registry profiles*, with the hosts they reach.

Without a mail server (Integrations › Mail), no mail is sent and Connected features shows mail as
*Not configured*. There is no built-in default host.

**GitLab** connections are made on **Integrations › Connections** (`/config/integrations`, admins only): one connection
per GitLab instance and host, gitlab.com or self-managed. The address must be `https`; private networks (10/8,
172.16/12, 192.168/16, IPv6 unique-local) are allowed, loopback, link-local and cloud metadata addresses are refused,
and the check runs again on every address the name resolves to, when the connection is saved and when it is tested.
An internal GitLab whose certificate comes from a company CA takes that CA on the connection itself (*Corporate CA
(PEM)*, for that host only); `REQUESTS_CA_BUNDLE` stays the way to trust a CA for every client in the pod. TLS
verification cannot be turned off, and redirects are not followed. There is no built-in GitLab address either: with no
connection and no `GITLAB_URL` (the setting, else the environment variable), nothing calls GitLab. The legacy
`GITLAB_URL` + `GITLAB_API_TOKEN` keep working and show on the page as *GitLab (legacy settings)* until a connection
is saved for their host (`docs/gitlab-setup.md` lists the token's scopes and role). Since INTG-03 part C2 every GitLab call goes through the connection layer: the Test button,
issue sync, AI review file reads, manual scans, Renovate and discovery use the saved connection for their host (or the
legacy settings' virtual one). A scan clones only an `https` address (plain `http` only to loopback) on its
connection's own host and port; Bitbucket and Azure DevOps scans clone the connection's own address.

**DAST routing suggestions** (DAST-04) can read OpenAPI documents and Kubernetes Ingress or HTTPRoute manifests from a
Project's repository: the Read button on a Product's DAST routing page, Suggestions tab, Sources card. The read goes
through the repository's own SCM connection (GitLab, GitHub, Azure DevOps or Bitbucket), only when the button is
pressed, at one commit, for a fixed set of file names and places and at most 20 files; nothing runs on a schedule and
no redirect is followed. Connected features shows it as *DAST routing sources from repositories*, *On demand* while
an SCM connection exists. The same sources can also come from CI (`POST /api/v3/dast-route-sources/`, DAST-04 part
5): the pipeline runs `kubectl` against its own cluster and sends the file in, so the dashboard makes no request and
needs no access to the cluster.

**GitHub Enterprise Server** connections are made on the same page (INTG-04): edition *GitHub Enterprise Server*,
the server's `https` address, and its API at `<address>/api/v3` unless another API address is typed (it passes the
same check). The same address rules, company CA, proxy and no-redirect rules apply. Authenticate with a GitHub App
registered on that server (an App from github.com cannot be installed there; `docs/github-app-setup.md` describes the
manifest flow) or a fine-grained personal access token. The App's private key never leaves the application: GitHub
gets a short JWT, and the application's calls use one-hour installation tokens kept in its memory. Connected features
lists each enabled GitHub connection's API address under *GitHub (SCM)*.

**Azure DevOps Server** connections are made on the same page (INTG-07): edition *Azure DevOps Server*, the
collection's `https` address (for example `https://tfs.example.com/tfs/DefaultCollection`) and the server version it
runs, which sets the REST `api-version` every request names. Authenticate with a personal access token: Microsoft Entra
exists for Azure DevOps Services only, so a Server connection never calls `login.microsoftonline.com`, and an
air-gapped installation reaches nothing outside its network for it. The same address rules, company CA, proxy and
no-redirect rules apply, and a Server that uses an internal CA or a self-signed certificate takes it on the
connection (*Corporate CA (PEM)*). The scan runner's clone goes to the same host. `docs/azure-devops-setup.md`
describes the token, the version choice and the IIS Basic Authentication requirement. Connected features lists each
enabled connection's address under *Azure DevOps (SCM)*.

**Bitbucket Data Center** connections are made on the same page (INTG-08): edition *Bitbucket Data Center*, the
installation's `https` address with its context path, and its API at `<address>/rest/api/latest` unless another API
address is typed. The same address rules, company CA, proxy and no-redirect rules apply; an air-gapped installation's
Bitbucket calls stay on its network. The connection test reads the version from `application-properties` without the
token (below 8.0 refused, below 9.0 a warning). The scan runner's clone goes to the same host, at
`<address>/scm/<key>/<slug>.git`. Connected features lists it under *Bitbucket (SCM)*. Bitbucket Cloud is not available
air-gapped. `docs/bitbucket-setup.md` describes the HTTP access token, the context path and the version policy.

**Jira** connections are made on the same page (INTG-06): issues only, for the projects bound to one of the connection's
project keys. **Jira Data Center** (edition *Jira Data Center*) takes the installation's `https` address **with its
context path** when it has one (Jira's own Base URL, for example `https://jira.example.com/jira`), and its API at
`<address>/rest/api/2`, the context path kept. Authenticate with a personal access token (Jira 8.14 or later, sent as
`Authorization: Bearer`). The same address rules, company CA (*Corporate CA (PEM)*, for that host), proxy and
no-redirect rules apply; a Data Center inside your network reaches nothing outside it, and Jira's own rate-limit bucket
(an administrator's setting) is answered with `429` and its headers, which the application obeys. The connection test
reads `serverInfo` without the token (below 8.14 refused, below 10.3 a warning). **Jira Cloud** (edition *Jira Cloud*) is
`https://<site>.atlassian.net/rest/api/3`; with a **scoped API token or a service account** it is
`api.atlassian.com` (`https://api.atlassian.com/ex/jira/<cloudId>/rest/api/3`) for every call, plus one
unauthenticated request to the site (`/_edge/tenant_info`) when the connection is saved, for its cloud id. Jira Cloud is
not available air-gapped. Connected features lists each enabled connection's API address under *Jira*.
`docs/jira-setup.md` describes the bot account's permissions, both editions' tokens, the workflow policy and the rate
limits.

### Not available air-gapped

- **AI review**: every provider is an internet service. The rest of the application does not depend on it.
- **Jira Cloud** issues, with an API token or with a scoped token or service account (`api.atlassian.com`): internet
  services. A **Jira Data Center** connection stays inside your network.
- **No-Fix release check** against the public registries (available with a mirror profile, above).
- **The package content check's download** from the public registries. The check itself works from a content index
  package and mirror profiles, above.

## Scenario B: connected

Turn on only what you need. Each row of Connected features names the setting and links to its page.

| Path | Turn on with | Reaches |
|---|---|---|
| Intel feed download (one signed package for EPSS, KEV, OSV and GitHub advisories, and the licence renewal) | Vuln intelligence > Intel feed: download switch (`INTEL_FEED_ENABLED`), feed service address (`INTEL_FEED_URL`, https) and licence key (`INTEL_FEED_LICENCE_KEY`). While it is on, the EPSS and KEV row below and the OSV row are skipped | the one host in the feed service address, over HTTPS; it receives the licence key, the customer id and the application version, and no finding data |
| EPSS and KEV daily download | Vuln intelligence: auto-fetch (`VULN_INTEL_AUTO_FETCH_ENABLED`) | `epss.empiricalsecurity.com`, `www.cisa.gov` (or the URLs you set) |
| OSV advisory archives | Settings › Advisory: advisory auto-fetch (`VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED`) | `osv-vulnerabilities.storage.googleapis.com` (or the base URL you set) |
| No-Fix release check | Vuln intelligence: No-Fix (`NO_FIX_AUTO_RA_ENABLED`) | `pypi.org`, `registry.npmjs.org`, `repo1.maven.org`, `search.maven.org`, `api.nuget.org` |
| Package content check | Settings › Advisory (`ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED`; the check itself, `ADV_CONTENT_CHECK_ENABLED`, reads stored indexes and registry profiles only); skipped while the intel feed is on | `repo1.maven.org`, `pypi.org`, `registry.npmjs.org` |
| Scanner data at scan time | Settings › Scans: leave the local volumes empty | `semgrep.dev`, `ghcr.io` (Trivy), `osv-vulnerabilities.storage.googleapis.com`, `grype.anchore.io:443` (Grype's database, only when `Grype` is an enabled scanner; MS-GRYPE-01); while the intel feed is on, only `ghcr.io` (Trivy) and an explicitly chosen Semgrep Registry pack, see *Scanning while the intel feed is on* |
| Dependency-Check, image scans | Settings › Scans; with the scanner database volume set, Dependency-Check reads its database there and reaches nothing | Dependency-Check with the feed off and no volume: `services.nvd.nist.gov` (NVD), `www.cisa.gov` (KEV), `raw.githubusercontent.com` (Retire.js), `dependency-check.github.io` (hosted suppressions), `search.maven.org` (Maven Central), `api.guide.sonatype.com` (OSS Index), `registry.npmjs.org` (npm audit); image scans: the image registries |
| AI review | Settings › AI review (`AI_REVIEW_ENABLED` and a provider key) | `openrouter.ai`, `generativelanguage.googleapis.com`, or your OpenAI-compatible endpoint |
| GitLab (discovery, files for AI review, scan refs, issues); `docs/gitlab-setup.md` | Integrations › Connections: a connection (or the legacy `GITLAB_URL` and `GITLAB_API_TOKEN`) | each enabled GitLab connection's host |
| Renovate MR refresh (Dependency updates) | Integrations › Connected features › Dependency updates (`RENOVATE_REFRESH_ENABLED`) | your GitLab, and each enabled GitHub, Azure DevOps and Bitbucket SCM connection's API address |
| Public repositories without a token (MS-PUBLIC-01) | Settings › Scans › Runner: Scan public repositories without a token (`MANUAL_SCAN_PUBLIC_CLONE_ENABLED`, off by default); only for a repository on `github.com` or `gitlab.com` whose host has no connection | the dashboard: `api.github.com` or `gitlab.com` on 443 (the branch's commit and the file list, no credential, no redirect followed); the scan runner: `github.com` or `gitlab.com` on 443 (the clone, no credential) |
| Slack / Teams digests | a webhook on each project | the webhook address |
| GitHub Issues | Integrations › Connections: a GitHub connection with Issues on, bound to a project (Project settings > Issue tracker target); the issues opened before keep using the legacy setting `GITHUB_API_TOKEN` (listed under Integrations › Connections › Legacy settings) | the connection's API address (`api.github.com`, `api.<subdomain>.ghe.com` or `<host>/api/v3`); `api.github.com` for `GITHUB_API_TOKEN` |
| Jira Cloud issues; `docs/jira-setup.md` | Integrations › Connections: a Jira Cloud connection (e-mail and API token; or, with the scoped-token option, a scoped API token or a service account's token) with Issues on, bound to a project (Project settings > Issue tracker target); the issues opened before keep using the legacy settings `JIRA_URL`, `JIRA_EMAIL` and `JIRA_API_TOKEN` (listed under Integrations › Connections › Legacy settings) | the connection's API address, `https://<site>.atlassian.net/rest/api/3` (or your custom domain); for a scoped token or a service account, `api.atlassian.com` (`https://api.atlassian.com/ex/jira/<cloudId>/rest/api/3`), and the Jira site once, when the connection is saved, for its cloud id (`https://<site>.atlassian.net/_edge/tenant_info`, no credential); the `JIRA_URL` host for the legacy settings |
| Jira Data Center issues (INTG-06); `docs/jira-setup.md` | Integrations › Connections: a Jira Data Center connection (a personal access token, Jira 8.14 or later; the company CA on the connection when it is internal) with Issues on, bound to a project (Project settings > Issue tracker target) | your installation's `<address>/rest/api/2` with its context path (`https://<host>/jira/rest/api/2`), inside your network; private addresses are allowed, `HTTPS_PROXY` applies unless the host is in `NO_PROXY`; nothing outside your network |
| Azure Boards work items | Integrations › Connections: an Azure DevOps connection (Services or Server; an Entra service principal or a personal access token) with Issues on, bound to a project (Project settings > Issue tracker target); the work items opened before keep using the legacy setting `AZURE_DEVOPS_TOKEN` (listed under Integrations › Connections › Legacy settings) | the connection's address (`https://dev.azure.com/<organization>` or the Server collection), and `login.microsoftonline.com` for an Entra connection; `dev.azure.com` for `AZURE_DEVOPS_TOKEN` |
| GitHub (SCM: discovery, scan refs and trees, files for AI review, dependency pull requests) | Integrations › Connections: a GitHub connection (a GitHub App or a personal access token) | `api.github.com`, `api.<subdomain>.ghe.com`, or your Enterprise Server's `<host>/api/v3` |
| Azure DevOps (SCM: discovery, scan refs and trees, files for AI review, dependency pull requests, and the scan runner's clone) | Integrations › Connections: an Azure DevOps connection (Services: a Microsoft Entra service principal or a personal access token; Server: a personal access token); `docs/azure-devops-setup.md` | Services: `dev.azure.com` (the connection's `https://dev.azure.com/<organization>`), and `login.microsoftonline.com` for an Entra connection (a personal access token never calls it); `<organization>.visualstudio.com` only as an alias for repository addresses written in the old form, never requested: the scan runner clones the connection's own `dev.azure.com` address for those too; Server: the collection address you typed |
| Time stamp for sealed scan reports (RPT-03); `docs/scan-reports.md` "Electronic seal" | Integrations › Mail › Scan reports: time stamp server (`SCAN_REPORT_TSA_URL`; http or https, https when `SCAN_REPORT_TSA_USERNAME` or `SCAN_REPORT_TSA_PASSWORD` is set), used only while a signing key is installed | the one host in that address: one RFC 3161 request per sealed PDF report, carrying a hash of the signature and nothing of the report; no redirect is followed. Air-gapped: leave it empty and reports are sealed without a time stamp (PAdES B-B) |
| Bitbucket (SCM; INTG-08 parts A-D: the connection test, repository discovery, scan refs and trees, files for AI review, the scan runner's clone and dependency pull requests; the "Open in Bitbucket" link is built without a request); `docs/bitbucket-setup.md` | Integrations › Connections: a Bitbucket connection (Cloud: an API token or an access token; Data Center: an HTTP access token) | Cloud: `api.bitbucket.org` for the API, `bitbucket.org` for the scan runner's clone (never `media-api.atlassian.com`, Git LFS; `id.atlassian.com` only in the administrator's browser, to create a token); Data Center: your installation's `<address>/rest/api/latest` and its clone address |

The EPSS address is the one FIRST documents (<https://www.first.org/epss/data>). It answers one redirect, on the same
host, to the day's file. An installation whose stored address is still the earlier default,
`https://epss.cyentia.com/epss_scores-current.csv.gz`, reaches `epss.cyentia.com` first, which redirects to
`epss.empiricalsecurity.com`: allow both hosts until that address is changed under **Vuln intelligence > Sources and
threshold**.

AI review sends finding details and the code excerpt it reads from GitLab to the provider. Take that into account
in your data processing agreement.

### The intel feed download

One signed package a day from the feed service replaces the EPSS, KEV and OSV downloads above (the OSV archives carry the GitHub advisories), and
carries the package content index as well. Turn it on under **Vuln intelligence > Intel feed** (`/config/vuln-intel`):
*Download the intel feed daily* (`INTEL_FEED_ENABLED`, off by default), the feed service address (`INTEL_FEED_URL`,
https only) and the licence key (`INTEL_FEED_LICENCE_KEY`). The key is write-only: the page says whether it is set and
where it comes from (the database or the pod's environment, for example a Kubernetes secret) and never shows it. The
firewall opens one host, the one in the address.

- **When it runs.** As the first step of the nightly threat intel chain (the card says the time, in Turkey time, as
  *Next check*), so the advisory checks, No-Fix and the automatic risk acceptance rules that follow read the package's
  data the same morning. One check a day across every pod. A day that failed is closed by the next morning's package,
  which is cumulative; *Check now* on the card runs a check at once (admin and security admin).
- **What a check does.** It asks the feed service for the licence first (this is how a renewal arrives), then for the
  newest package, then, for an installation that is behind, for the snapshot the delta builds on: at most two
  packages. Each is verified (the signature, then every file's size and SHA-256) before anything is applied, and only
  the ecosystems chosen under Settings › Advisory are applied.
- **While it is on**, the daily EPSS, KEV and OSV downloads are skipped and so are their *Fetch now* buttons: they
  answer with a sentence that points at *Check now* and the upload, which stay open (INT-09 review F1). A settings
  database that cannot be read counts as "the feed may be on": the direct downloads and the public
  package download stay closed until it can be read (F2). Connected features shows these rows *Off*. If the feed stops working because of the licence or the network, nothing
  falls back to them on its own: turn the download off to use them again. Uploading a package by hand still works
  (unless a licence in force is not active, below); with the download on, a rollback lasts only until the next check,
  because the download never goes backwards.
- **What the card shows.** Whether the download is on, the feed service's host, the proxy (below), when the next check
  is, the last check (when, how it started, the newest package on the service, how much it downloaded), how long and how
  many checks have been failing, and the last five checks. A check that did not do its work says why in one sentence:
  the address or key missing, the key refused, the licence not active, the service not reachable (with the kind of
  failure, for example `ConnectTimeout`, `SSLError` or `ProxyError`, and a reference to find it in the application
  log), a package refused (the card's *Last failed attempt* says why), and so on. The licence key and whatever free
  text the service sends with a refusal are never shown.
- **On the scan readiness page,** for an installation that fills the OSV-Scanner volume (*Scanning without the
  internet*), a failing download or a licence that is not active adds a sentence to the database row: the feed has not
  been downloaded since that date (or yet), for that reason, so its newer OSV data would not show there. The row's
  status is never changed by it.

### Feed mode: one address for third-party data

An installation with the intel feed on (the download switch on, and the feed service address and licence key set) is in
*feed mode*: it gets every third-party data set from the feed and contacts no other data source. Connected features
says so in a line above the list and marks each row of Threat intelligence, Package registries and Scan runner:

- **Comes from the intel feed** (named with the feed sections that carry it): the path is *Off* while the feed is on.
  Today: the EPSS and KEV download, the OSV advisory archives, the NVD CVE records
  (`nvd-cve`; the per-CVE NVD API stays off while the feed is on), the No-Fix release check (`package-versions`: the
  check reads the stored version lists and asks no public registry), the OSV-Scanner database (`osv-scanner`: the
  scan reads the offline volume that you fill from a feed package, above, and is refused without one) and
  Dependency-Check's data (`nvd-datafeed`, `retirejs`, `dc-suppressions`: the updater builds its database on the same
  volume, and a build-based scan is refused without it).
- **Planned for the intel feed** (with the task that brings it): the path is unchanged for now and runs as its own
  switch says, so the firewall still needs its hosts. Today: the package content check (`content-index` and
  `release-digest`, ADV-15-F1 and CPE-02-F3; its public download is already closed while the feed is on). It stays
  here: the path lists of the content index are not published in the feed (decision ADV-15-F1-K6 = no, 2026-10-16),
  and it moves to *Comes from the intel feed* only if that is reopened (INT-07-F3).
- **Outside the intel feed** (with the reason): not the feed's to carry. The Semgrep rules (the Semgrep Rules License
  does not allow redistribution), the Trivy database (the terms for redistributing it are the INT-07-F2 question, so
  Trivy still downloads it or reads a mirror or an offline volume), the images you scan, your repositories and your
  own package registry profiles. See *Scanning while the intel feed is on* for what a scan reaches.

Everything under *Services you configure* (GitLab and the other connections, Keycloak, mail, SIEM, chat, Kubernetes), the
AI review providers and the test buttons are yours or your provider's, so they are outside the feed by nature and carry
no mark. The feed failing (the licence, the network) does not switch a path back to its own download: turn the feed
off for that. The Data sources page shows *From the intel feed* on the sources the feed brings in. A switch under
Settings that turns a path on also says whether the feed carries it.

### Behind a proxy

The download, like the application's other HTTP clients, reads the standard variables from the pods' environment:
`HTTPS_PROXY` (also `HTTP_PROXY`, `ALL_PROXY`) and `NO_PROXY`, in either case. It never reads a `.netrc`, never follows
a redirect, never turns TLS verification off, and accepts `http` only for the local machine (the tests).

- **`HTTPS_PROXY` reaches every HTTP client in the pod,** not only this one. List what must not go through the proxy in
  `NO_PROXY`: the cluster's own addresses (for example `.svc`, `.cluster.local` and the Kubernetes API host) and any
  internal Keycloak, GitLab, Jira or registry mirror host (a GitLab connection's calls, its Test button included,
  follow the same variables). A login in the proxy address is never shown: the card names
  the proxy as host and port only, as the download would choose it, or says that no proxy applies (for example
  because `NO_PROXY` covers the feed host).
- **A proxy that inspects TLS** presents its own certificate. Put its CA in a file in the pod and point
  `REQUESTS_CA_BUNDLE` (or `CURL_CA_BUNDLE`) at it. That file replaces the default list of CAs for every client that
  reads the variable, so it must hold the public CAs as well: append the proxy's CA to a copy of the system bundle.
  A certificate the client does not trust shows on the card as `SSLError`.

### The licence

A licence is one signed file, `<customer>.secops-licence`, that says whose installation it is, from when until when it
is valid, and what it grants: `intel_feed` (the download) and `ai_review` (AI review of findings). The application
checks the signature offline against the keys built into the release; nothing is sent anywhere to check it. An admin
installs it under **Vuln intelligence > Intel feed > Licence** (at most 64 KiB). The licence key is another thing: it
identifies the installation to the feed service, and the licence is the signed statement of what it may do. Both come
from the vendor. The format is `docs/intel-licence-format.md`.

- **Whether a licence decides anything.** An installation that has one installed, or whose deployment sets the
  environment variable `SECOPS_LICENCE_REQUIRED` (`true`), depends on it. Without one and without the variable the
  installation works as it did before licences. A licence that leaves a right out (for example `ai_review`) keeps that
  feature off whatever its dates, and the feature's own settings page says so.
- **What the section shows.** The state (active, ending within 14 days, not active, expired, not valid yet, or no longer
  verifying), the reason in one fixed sentence, and, for a licence that verified, the customer, the licence id, how long
  it is valid, when and how it was installed (uploaded, or from the feed service), and which rights it grants and which
  it leaves out. A licence that no longer verifies shows none of its own fields.
- **When it is not active** (expired, or the feed service reports it unpaid, suspended or revoked, with the date it
  began): the intel feed is not downloaded (the daily check still asks the feed service once for a renewal), AI review
  does not start, a feed package uploaded by hand is refused too (a rollback included), and a band above every page
  says so. Scans, findings, risk acceptance, reports and the threat intelligence already in the database keep working.
  The four reasons the feed service may give are the only words of its answer the page uses.
- **Renewal.** The daily check asks for the newest licence file of the key's customer; a newer one is installed by
  itself and audited as renewed, and the next check then finds the licence active. An installation without internet
  access installs the renewed file by hand. An older licence is never installed over a newer one.
- **Without internet access** nothing is downloaded and only the licence's own dates decide: a licence that has expired
  is not active, whatever was paid.

## Inbound: provider webhooks (optional)

Everything above is outbound: the application calls out. There is one **inbound** path, and it is **off** in this
installation until the user decides to open it (INTG-09 part D, decision K32): `POST /integrations/webhooks/<id>`, where
a GitLab, GitHub, Jira Cloud, Bitbucket or Azure DevOps webhook tells the dashboard that an issue changed. Polling
(every 10 minutes, per connection) reads the same state without any inbound path, so nothing depends on this.
`docs/tracker-sync.md` is the guide to polling, to what the pages show and to each provider's webhook setup; this
section is only what the network needs.

**Two switches, both needed.** `INTEGRATION_WEBHOOKS_ENABLED` (Integrations › Connected features › Integration switches › Inbound webhooks;
administrators, confirmed; seeded off) opens the path for the whole installation, and each connection has its own
*Accept webhooks* switch on its page (Integrations › Connections › the connection › Webhooks card), which also needs a
secret generated there. With either switch off, or for an unknown id, a disabled connection or a connection without a
secret, the path answers `404` with the same body: nothing reveals which. Connected features shows the path in its own
*Inbound* box with the switch's state and how many connections accept.

**What arrives and what is done with it.** The URL carries the connection's random public id (16 bytes, hex), never
its number. The body is capped at 1 MiB before it is parsed; more than 120 deliveries a minute from one address, or to
one hook, are answered `429`. Every delivery is verified against the connection's secret with a constant-time
comparison: GitLab's secret token (`X-Gitlab-Token`), or GitLab's own signing token (`webhook-signature`; GitLab
generates it, the administrator pastes it on the connection's card, see `docs/tracker-sync.md`); GitHub's `X-Hub-Signature-256` (the SHA-1
`X-Hub-Signature` alone is refused); Jira Cloud's and Bitbucket's `X-Hub-Signature`; Azure DevOps service hooks carry
**no signature** and are authenticated with HTTP basic authentication (user name `webhook`, the secret as the
password), which is why the connection page warns and recommends polling for Azure Boards. A refused delivery is a
counter and a reason on the connection row, never a stored row. An accepted delivery is answered within a second with
`202` and only queued: the minute job `webhook_dispatch` then reads the issue **from the tracker's API** through the
connection's own client. **A webhook is a hint**: nothing in its body is written, so a leaked secret can at most cause
a needless read of an issue the dashboard already knows, or a scan of a repository an Environment already names,
within the hourly cap below; it cannot change a finding or a link. A delivery id is remembered for 72 hours, so a replay is a
`duplicate`. Jira Data Center's webhook secret support is not confirmed in its documentation: a Jira Data Center
connection cannot turn webhooks on until that is checked on a real installation.

**Push and tag events start scans (optional, INTG-09 part E).** A third switch, the connection's *Start a scan on push
and tag events* (Webhooks card; administrators, audited, off by default), lets a GitLab push or tag push, a GitHub
push, a Bitbucket push (Data Center: refs changed) or an Azure DevOps code push queue a manual scan. It needs the two
switches above **and** `MANUAL_SCAN_ENABLED`; each is read again when the minute job takes the delivery, so turning
one off stops queued deliveries too. The event only *selects*: its repository path or id is compared with the
Environments whose own stored repository address is on this connection (resolved as a manual run resolves it), and
the scan clones the Environment's address through the connection, exactly as a manual run does; no address in a body
is ever fetched. A branch push scans the Environments last scanned on that branch, a new tag the Environments last
scanned on a tag (decision K39 a); a deleted ref scans nothing. One active scan per Environment still holds (a busy
Environment is skipped and counted), the same commit on the same Environment within ten minutes is skipped, and a
connection starts at most 20 scans an hour (an atomic counter on its row, shared by every pod). The audit actor is
`Webhook <connection>`, a system actor. No new outbound path: the ref lookup and the runner's clone are those of any
manual scan, through the Environment's connection.

**Network, when you open it.** TLS terminates at the ingress; the application does not know the scheme, so the HTTPS
requirement (mandatory for Azure's basic credential) is the ingress's job. Allow only the providers' addresses on the
ingress for this path: GitHub's `hooks` ranges from `GET https://api.github.com/meta`, gitlab.com's published webhook
IP ranges, Atlassian's published IP ranges (Jira Cloud, Bitbucket Cloud), and Azure DevOps' published service-hook
ranges (the "Azure DevOps" service tag). A **self-managed GitLab** refuses to send webhooks to a local or private
address by default: its administrator must allow it under Admin > Settings > Network > Outbound requests ("Allow
requests to the local network from webhooks and integrations"), or add the dashboard's address to the allowlist. With
`PROXY_FIX_X_FOR` set (SEC-03) the rate limit keys by the forwarded client address; without it, by the ingress's. The
webhook secret is rotated on the connection page; the old one stops working at once, and the audit log records `***`.

## Database

**Connections the application opens.** Each gunicorn worker keeps a pool of `DB_POOL_SIZE` (default 8) connections
and may open `DB_MAX_OVERFLOW` (default 12) more under load. The ceiling is:

    GUNICORN_WORKERS (4) × (DB_POOL_SIZE + DB_MAX_OVERFLOW) × replicas = 4 × 20 × 2 = 160

Keep it well below the server's `max_connections` minus `superuser_reserved_connections`, with room for migrations,
jobs and operators. During a rolling deploy one extra pod runs for a while (`maxSurge: 1`), so count one more.

**Server TCP keepalives.** Set these on the PostgreSQL server:

    tcp_keepalives_idle = 60
    tcp_keepalives_interval = 10
    tcp_keepalives_count = 3

A client connection whose close never reaches the server (for example, when kube-proxy in IPVS mode has dropped an
idle entry after 900 s) otherwise stays open on the server for about two hours: the operating system default. With
these values the server drops it in about 90 seconds. Put them in the PostgreSQL deployment's own configuration. For
the Bitnami chart:

```yaml
primary:
  extendedConfiguration: |
    tcp_keepalives_idle = 60
    tcp_keepalives_interval = 10
    tcp_keepalives_count = 3
```

`ALTER SYSTEM` also works and survives restarts, but it lives only in the data volume: a new installation or a
restored volume loses it.

The application sets client-side keepalives with the same values and recycles a connection after 30 minutes.

**Early warning.** *Job Health* shows how many connection slots are in use against the usable total. A check every
5 minutes marks the *db_connection_watch* job failed and logs a warning at 80% and above.

## Keeping the list honest

`services/outbound_registry.py` is the list both the page and this document follow.
`tests/test_air_01_outbound_drift.py` fails when the code gains an outbound call that is not in that list, so a new
path cannot reach production without appearing on the page.
