# Scans runner deployment and acceptance

## Building the runner image

The repository-local build context is [`scan-runner/`](../scan-runner/README.md).
Build the production Linux image from the repository root:

```bash
docker buildx build --platform linux/amd64 --load \
  -t registry.example.com/scan-runner:2026.09.22 scan-runner
docker push registry.example.com/scan-runner:2026.09.22
```

The build checks every scanner it downloads against a SHA-256 pinned next to
the scanner's version in `scan-runner/Dockerfile`, and stops on a mismatch
(SEC-02). To move a scanner to a new version, change the version and its digest
together; where each digest comes from and how to verify it is in
[Bumping a scanner version](../scan-runner/README.md#bumping-a-scanner-version).
The base image is pinned by digest too, and Semgrep's Python dependencies by a hash
lock that pip must match (SEC-02b); moving the base image, or regenerating the lock
at a Semgrep bump, is in the same README
([Bumping the base image](../scan-runner/README.md#bumping-the-base-image)).

After the push, configure one immutable image reference in the Scans settings:
`MANUAL_SCAN_AGENT_IMAGE=registry.example.com/scan-runner@sha256:<registry-manifest-digest>`.
Do not use a mutable tag or the local image ID. The separate digest setting is
kept only as a legacy migration fallback for older deployments.

`MANUAL_SCAN_SCANNERS` is the allow-list for repository scanners selected by a
new scan (`Trivy`, `Semgrep`, `OSV-Scanner`, `Dependency-Check`, or `Trivy
Image`). The default Semgrep rules are the small set of open-licensed (MIT) rules
the runner image carries (`/opt/scan-runner/rules/bundled`); an installation can mount
its own (`MANUAL_SCAN_SEMGREP_RULES_VOLUME`). The Semgrep Registry's packs
(`p/default` and the rest, Semgrep Rules License v1.0) run only after an administrator
turns on `MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED`; `MANUAL_SCAN_SEMGREP_RULESET` then
selects the collection (`p/default` while it is empty). What each source covers,
their licenses and where to download more are in `docs/semgrep-rules.md`. Offline OSV/Trivy modes are only needed when
the runner has a preloaded database or an approved mirror; leave them disabled
when the runner has network access.

The runner is deployed into a dedicated namespace (`scan-runner` in the examples
below; `MANUAL_SCAN_NAMESPACE` names yours: it is required and has no default, and until it is set the readiness check
reports scans as not ready and nothing is dispatched). Apply the base resources (namespace,
quotas, service accounts, Role, NetworkPolicy) and the admission policy before
enabling `MANUAL_SCAN_ENABLED`:

```bash
kubectl apply -f <base manifests of the runner namespace>
kubectl apply -f <admission policy>
```

The dashboard's own service account must be allowed to create, read and delete Jobs and
Secrets in the runner namespace. When the dashboard runs in another namespace than the
Jobs, bind the dispatch Role to that service account in the runner namespace
(`<dashboard namespace>:<service account>`).

The namespace enforces the Kubernetes restricted Pod Security profile. The
`scan-runner` service account has no API permissions and its token
is not mounted. Admission denies mutable images and containers without the
restricted security context.

The base NetworkPolicy permits DNS, public HTTPS, and the dashboard callback in
the dashboard's namespace. It blocks private networks, the Kubernetes API,
databases and cloud metadata. An internal GitLab, registry, mirror or callback
needs a deployment overlay containing its exact namespace selector or CIDR and
port. Do not replace this with unrestricted private-network egress.

The cluster CNI must enforce Kubernetes NetworkPolicy. The existing `mscan`
profile uses kindnet and is unsuitable for isolation acceptance; a policy-aware
profile can be created with Calico and tested independently:

```bash
minikube start -p mscan-policy --driver=docker --container-runtime=containerd \
  --cni=calico --cpus=2 --memory=3072
MANUAL_SCAN_MINIKUBE_PROFILE=mscan-policy \
MANUAL_SCAN_KUBE_CONTEXT=mscan-policy \
scripts/manual_scan_cluster_acceptance.sh
```

For the local `mscan` minikube profile, the callback runs on the Docker host.
Apply the minikube variant of the base manifests; its exception is limited to
`192.168.49.1:5001`.

Run the repeatable infrastructure acceptance with:

```bash
scripts/manual_scan_cluster_acceptance.sh
```

The script applies the resources, proves the dispatcher and runner RBAC
boundaries, verifies that admission rejects a mutable image, and runs a real Pod
that checks DNS/public HTTPS while proving that no service-account token exists,
the metadata/Kubernetes API endpoints are unreachable, and Kubernetes enforces
the Job deadline. It removes only its own acceptance Jobs on exit.

Production rollout additionally requires:

- a registry-manifest digest for the scan-runner image;
- callback token and Kubernetes CA mounted from files in the dashboard pod;
- exact egress overlays for private SCM/mirrors;
- a successful backup/restore and application rollback rehearsal against the
  supported PostgreSQL release.


## Clone through a connection (INTG-03 part D)

A scan clones only from a host that has a connection in Integrations › Connections
(a saved one, or the legacy `GITLAB_URL` one) that is enabled and reads
repositories (SCM). Any other host is refused when the scan is queued, and scan
readiness says so on the Repository row. The checkout container gets, from that
connection:

- **The token.** Step 3 of the clone credential order is the connection's own
  credential (project and portfolio overrides still come first). A GitHub App
  connection gives the runner an installation token minted at dispatch for the
  one repository, Contents read only, never the App's private key.
- **The user name.** `--username` is passed to `checkout` only when the
  provider's clone user name is not `oauth2`; GitHub's is `x-access-token`.
  A GitLab Job's arguments are therefore what they were, and a runner image
  older than the flag keeps cloning GitLab. **A runner image with
  `--username` is needed only before the first GitHub clone**: build it, push
  it and set the new digest in `MANUAL_SCAN_AGENT_IMAGE` first.
- **The CA.** A connection with its own CA bundle puts it in the Job's clone
  Secret as a second key, `ca.pem`, next to `token`, and the checkout
  container gets `GIT_SSL_CAINFO=/var/run/secrets/secops-clone/ca.pem`. Git
  reads it natively, so this needs no new runner image.
- **The proxy.** `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` (either case) of
  the dashboard pod are copied into the checkout container's `env`, as they
  are. A proxy address with a user name or password in it is not copied and
  the application logs a warning naming the variable: a Job spec is readable by
  whoever can read Jobs, and a credential belongs in a Secret. The runner's
  NetworkPolicy must still allow the proxy.

## Scans on GitHub (INTG-04 part C)

A GitHub connection (Integrations › Connections: github.com, GHE.com or GitHub
Enterprise Server; a GitHub App or a fine-grained personal access token) with
its SCM capability on can be scanned like a GitLab one. What differs:

- **The repository address is `owner/repo`.** GitHub has no subgroups, so an
  Environment address with anything after the repository name
  (`https://github.com/acme/app/tree/main`) is refused when the scan is
  queued, before any request.
- **Refs and the tree come from GitHub.** The ref is resolved with
  `GET /repos/{owner}/{repo}/commits/{ref}` (`Accept:
  application/vnd.github.sha`): a branch, a tag, `heads/x`, `tags/x` or a SHA.
  An unknown ref is refused. The tree is one request
  (`git/trees/{sha}?recursive=1`); when GitHub cuts it (100 000 entries or
  7 MB), or it has more than 50 000 files, the scan gets the usual warning
  that the repository listing was truncated.
- **The clone credential.** Step 3 of the order is now the connection
  provider's own (`ScmProvider.clone_credential`). A GitHub App mints, at
  dispatch, an installation token for the job's one repository with Contents
  read only (it lives at most an hour; the clone is the Job's first container,
  so a longer scan deadline does not matter). The Job's clone Secret holds
  that `ghs_…` token and never the App's private key. A token connection gives
  its token. When GitHub refuses the token (for example a suspended
  installation, or an App that lacks the Contents permission), dispatch fails
  the attempt with "GitHub did not give a clone token for <host>" (the
  sentence names the connection's provider, so an Azure DevOps connection
  says "Azure DevOps …") and a
  reference; the GitHub answer is in the application log under that
  reference. No other credential (`MANUAL_SCAN_CLONE_TOKEN`) is tried for that
  host. Project and portfolio `CLONE_TOKEN_*` overrides still come first.
- **The runner image.** The checkout runs with `--username x-access-token`,
  so the runner image must be one built after INTG-03 part D (see above)
  before the first GitHub scan. GitLab scans do not need it.
- **AI review** reads a GitHub repository's file with
  `GET /repos/{owner}/{repo}/contents/{path}?ref=` (raw, first 1 MiB), one
  request per finding, when the Project has no GitLab path and one of its
  Environment addresses is on a GitHub connection.

To check a GitHub App's token on a live acceptance: the Secret's `token` key
starts with `ghs_`, and `grep -c ghs_` on the application log stays 0.

## Scans on Azure DevOps (INTG-07 part C)

An Azure DevOps connection (Integrations › Connections: Azure DevOps Services
with a Microsoft Entra service principal or a personal access token, or an
Azure DevOps Server collection with a personal access token) with its SCM
capability on can be scanned like a GitLab one. What differs:

- **The repository address.** Only the connection's own organization (or
  Server collection), then `<project>/_git/<repository>`, with nothing after
  it: `https://dev.azure.com/<org>/<project>/_git/<repo>`, the legacy
  `https://<org>.visualstudio.com/[DefaultCollection/]<project>/_git/<repo>`,
  or `https://<server>/<collection path>/<project>/_git/<repo>`. Another
  organization, an address without `_git`, or a page of the repository
  (`.../_git/<repo>/pullrequests`) is refused when the scan is queued, before
  any request. The job keeps the path in one form
  (`<org>/<project>/_git/<repo>`), whichever of the two Services hosts the
  Environment names; the runner clones the Environment's address as it is.
- **Refs and the tree come from Azure DevOps**, every request with the
  connection's `api-version` (Services `7.1`; a Server connection's own). A
  SHA is checked at `commits/{sha}`; a name is looked up at
  `refs?filter=heads/<ref>&peelTags=true` and must be the exact branch name
  (`main` is not `main-2`), then at `filter=tags/<ref>` (an annotated tag is
  peeled to its commit); `heads/x` and `tags/x` ask one kind. The tree is one
  request (`items?recursionLevel=full` at the commit): more than 50 000 files
  gives the usual "listing was truncated" warning, and an answer over 32 MiB is
  not read (the scan gets the same warning with no manifests).
- **The clone credential.** A PAT connection gives its PAT, sent as Basic with
  the user name `pat` (`--username pat`): the same arguments a GitHub token
  connection has. An Entra connection gives, at dispatch, an access token for
  Azure DevOps from Microsoft Entra (this process's while it has at least 45
  minutes left, else a new one; Entra's tokens live about an hour). The Job's
  clone Secret holds that token and nothing else: never the client secret,
  never the certificate's key. The token cannot be narrowed to one repository:
  it carries the service principal's organization and project permissions, so
  keep that principal at Basic access and Reader on the projects it scans.
  When Entra refuses the token, dispatch fails with "Azure DevOps did not give
  a clone token for <host>" and a reference; no other credential is tried.
  Project and portfolio `CLONE_TOKEN_*` overrides still come first, and an
  override is sent as Basic (it is a PAT).
- **The auth scheme.** An Entra token is not a password: the checkout gets
  `--auth-scheme bearer` (and no `--username`), and the runner hands git the
  header `Authorization: Bearer <token>` through `GIT_CONFIG_COUNT` /
  `GIT_CONFIG_KEY_0=http.https://<host>/.extraheader` /
  `GIT_CONFIG_VALUE_0` in git's environment: on no command line, in no
  `.git/config`, and sent to the clone address's origin only. The flag is sent
  only for bearer, so GitLab, GitHub and PAT Jobs keep their arguments byte for
  byte and run on the current image.
- **The runner image.** `--auth-scheme` needs a runner image built from this
  `scan-runner/runner.py` (git 2.31 or later reads `GIT_CONFIG_COUNT`; the
  Debian bookworm base has a newer git, so only the script changes). **Build,
  push and pin that image (`MANUAL_SCAN_AGENT_IMAGE` digest) before the first
  scan through an Entra connection.** An older image refuses the unknown flag
  and the Job's checkout fails at once; PAT scans do not need the new image.
- **AI review** reads an Azure DevOps file with `items?path=/<path>` (raw,
  `Accept: application/octet-stream`, first 1 MiB), one request per finding
  (a branch that answers 404 is asked once more as a tag), when the Project has
  no GitLab path and one of its Environment addresses is on an Azure DevOps
  connection. There is no mapping and no name guess for Azure DevOps.

To check an Entra connection on a live acceptance: the Job's checkout `args`
end with `--auth-scheme bearer` and carry no `--username`, the clone Secret
has the `token` key only (plus `ca.pem` when the connection has a CA), and
neither the client secret nor `PRIVATE KEY` appears in the Job's YAML, the
clone Secret or the application log.

## Scans on Bitbucket (INTG-08 part C)

A Bitbucket connection (Integrations › Connections: a Bitbucket Cloud workspace
with an API token or an access token, or a Bitbucket Data Center installation
with an HTTP access token) with its SCM capability on can be scanned like a
GitLab one. What differs:

- **The repository address.** Only the connection's own repositories. On
  Cloud, `https://bitbucket.org/<workspace>/<repository>` of the connection's
  workspace (`.git` and a page such as `/src/main/...` are accepted). On Data
  Center, the connection's address (with its context path), then
  `projects/<KEY>/repos/<slug>` (the address discovery writes, a `/browse`
  tail accepted), `users/<user>/repos/<slug>` (a personal repository; a user
  name may carry `.` and `-`, such as `~john.smith`) or `scm/<key>/<slug>.git`.
  Another workspace, another context path or another page of the repository
  is refused when the scan is queued, before any request. The job keeps the
  path in one form: Cloud `<workspace>/<repository>`, Data Center
  `<KEY>/<slug>` or `~<user>/<slug>`. An address with a user name in it (the
  Cloud "Clone" box's `https://<user>@bitbucket.org/...`) has no connection:
  write it without the user name.
- **Refs and the tree come from Bitbucket.** Cloud: a SHA is checked at
  `commit/{sha}`; a name is `refs/branches/{name}` (a `/` in it stays in its
  encoded segment), then `refs/tags/{name}`. Data Center: a SHA at
  `commits/{sha}`; a name is `branches?filterText=<name>` with the exact name
  (`main` is not `main-2`; at most 5 pages of 100), then `tags/{name}` and its
  commit (an annotated tag's own object is never used). The tree is Cloud's
  `src/{sha}/?max_depth=16` pages, or Data Center's `files?at=<sha>` pages; it
  stops at 50 pages or 50 000 files, at a directory deeper than 16 levels
  (Cloud), and on Cloud when Bitbucket says the hourly limit is near
  (`X-RateLimit-NearLimit`). A cut tree gives the usual "listing was truncated"
  warning. Only a Cloud `next` on the API's own origin that names the same
  listing is followed.
- **The clone address is the connection's, not the Environment's.** A Data
  Center web address (`.../projects/KEY/repos/slug`) is not a git endpoint, so
  the checkout clones `ScmProvider.clone_url()`: Cloud
  `https://bitbucket.org/<workspace>/<repository>.git`, Data Center
  `<address>/scm/<key>/<slug>.git` (the key in lower case). It is built at
  dispatch from the connection's own address, never from an answer's
  `links.clone`; the job's `scm_uri` (the Scans page's link) stays the
  Environment's address. When it cannot be built (the Cloud connection's
  workspace changed since the scan was queued), dispatch fails with "The clone
  address of ... could not be built" and nothing else is cloned. GitLab, GitHub
  and Azure DevOps Jobs still clone the Environment's address, byte for byte.
- **The clone credential.** The connection's token (an API token, an access
  token or a Data Center HTTP access token), sent as Basic with the user name
  `x-token-auth` (`--username x-token-auth`). The token cannot be narrowed to
  one repository: use the least one, a Cloud project or repository access
  token or an API token with `read:*` scopes only, and on Data Center a
  project token with Read. Project and portfolio `CLONE_TOKEN_*` overrides
  still come first, also sent as `x-token-auth`.
- **The runner image does not change.** `--username` is the GitHub path; the
  image that clones GitHub clones Bitbucket.
- **AI review** reads a Bitbucket file in one request per finding, raw and
  cut at 1 MiB: Cloud `src/{ref}/{path}` (`HEAD` for the default branch),
  Data Center `raw/{path}?at=<ref>` (no `at` for the default branch). A Git LFS
  file on Cloud answers a redirect to Atlassian's media service, which is not
  followed: AI review reads no LFS file. It reads Bitbucket only when the
  Project has no GitLab path and one of its Environment addresses is on a
  Bitbucket connection; there is no mapping and no name guess.

To check a Bitbucket scan on a live acceptance: the Job's checkout `args`
start with `--uri <clone address ending in .git>` and carry
`--username x-token-auth`, the clone Secret has the `token` key only (plus
`ca.pem` when the connection has a CA), and the token appears neither in the
Job's YAML nor in the application log.

## Build sandbox (manual scan 07)

A scan with Dependency-Check resolves the project's Maven and Gradle dependencies first, in the `build-sandbox` init
container (plan MANUAL-SCAN-07; network: `docs/deployment-network.md`, "The build
sandbox"). Everything below is off until *Build-required SCA* (`MANUAL_SCAN_BUILD_SCA_ENABLED`) is switched on, and
that needs `MANUAL_SCAN_BUILD_IMAGE`. A Job without Dependency-Check does not change.

Settings (Settings › Scans):

- `MANUAL_SCAN_BUILD_IMAGE` (Runner): the `scan-build-sandbox` image as `<image>@sha256:...`; a tag alone is
  refused. It is frozen with each scan, like the runner image.
- `MANUAL_SCAN_BUILD_SIZE_LIMIT` (Runner, advanced): the `/build` emptyDir, 4Gi by default. It holds the copy of the
  source, the resolved jars and the build tools' caches (there is no cache between scans).
- `MANUAL_SCAN_RESOURCES__BUILD_SANDBOX__*` (Runner resources, row *Build Sandbox*): CPU 500m/2, memory 1Gi/4Gi,
  disk 2Gi/8Gi by default.
- The registry is the first enabled `maven` profile under *Package Registries* that is not public Maven Central: https
  with TLS verification only. With the intel feed off and no such profile the build resolves from Maven Central.

The Job:

- `initContainers`: `checkout`, the scanners sorted before Dependency-Check, **`build-sandbox`**,
  `scanner-depcheck`, the rest; `build-sandbox` runs `/opt/scan-sandbox/resolve-deps --tool auto --source /build/src
  --out /build/deps --mirror <profile address> --auth-type <none|basic|bearer|header> [--auth-header <name>]
  --credential-dir /var/run/secrets/secops-build-registry [--scope <path>]... --size-limit <build volume size> --timeout <s>
  --meta /build/resolve.json` (`--size-limit` is `MANUAL_SCAN_BUILD_SIZE_LIMIT`, the size the `build` volume gets: a source
  copy that does not fit is refused as `workspace_too_large`; `--timeout` is 1200 s, or the Job's deadline when that is
  shorter).
- Volumes: `build` (emptyDir), `sandbox-tmp` (emptyDir, 1Gi), and `build-registry-credential` (Secret
  `secops-build-registry-<job>-<attempt>`, mode 0400) when the profile has a credential. The Secret holds `secret`
  and, for basic authentication, `username`; it is written at dispatch from the profile's secret setting and deleted
  with the attempt's clone and callback Secrets.
- `scanner-depcheck` mounts `build` read-only at `/build` and adds `--scan /build/deps` to its arguments.
- Pod labels `secops.io/build-sandbox: "true"` and `secops.io/build-registry: build-registry-<profile id>` (from the profile id, never its name; `maven-central` is the no-profile case only, see `docs/deployment-network.md`).
- The application refuses to submit a Job that breaks the sandbox rules: the sandbox mounts no clone or callback
  credential, no scanner database, no Semgrep rules, no shared `/tmp` and sees the workspace only as `subPath: src`,
  read-only; only the sandbox mounts the registry Secret and the `build` volume writable (Dependency-Check read-only,
  nobody else); Secret volumes are only the clone, callback, registry, feed-login and image-registry ones; the sandbox runs the frozen
  build image and every other container the runner image; the pod has the label exactly when it has the sandbox.

Results:

- `resolve.json` is the Dependency-Check task's second report, `build_resolution`. The uploader sends it before the
  scanner's report, from `/workspace/.reports/dependency-check--build-resolution.json` (the runner copies
  `/build/resolve.json` there). The application stores it and never imports it; the scan page shows a table of the
  modules (path, tool, status, artifacts, duration, reason, hosts other than the registry seen in the build log). A
  file that does not match the schema reads as nothing resolved.
- Some modules not resolved: Dependency-Check still runs and its report is imported, the task succeeds, and the page
  marks it with "N modules of M could not be resolved": its missing findings do not mean those modules are clean.
- No module resolved: the runner does not start Dependency-Check and exits 79; the task fails with a sentence that
  points at the table.

To check a live acceptance: the Secret exists while the Job runs and is mounted only in `build-sandbox`; after the job
ends and its callback credential expires, the Secret is gone; the credential appears neither in the Job's YAML, nor in
the pod logs the application archives, nor in the application log (`grep` for the value).

## Private image registries (MS-07C, MS-07C-SEL)

`Trivy Image` pulls the image it scans from its registry with its own HTTP client. For an image on a private registry
(Harbor, Nexus, GitLab Container Registry, ECR, GCR, ACR, a private Docker Hub repository) it needs a login of its own.
This is off until *Container image scans* (`MANUAL_SCAN_IMAGE_SCAN_ENABLED`) is on; an image Trivy can pull without a
login is scanned as it always was. A profile is installation-wide, one per host; MS-07C-SEL allows several
profiles per host, each open to every Project or bound to Products and
Projects, and the run chooses one.

The profile:

- Add it under *Package Registries* with ecosystem *Container image registry (OCI)*. The address is `https://<host>` or
  `https://<host>:<port>` only (no login, path or query), TLS verification stays on, the authentication is *Basic auth*
  (user name and password or access token) or *Bearer token*, and the credential is the write-only field of the page:
  it is saved as the secret setting `PACKAGE_REGISTRY_<id>_SECRET`, never shown again, and written to the audit log as
  `***`. Use a **read-only robot account** that can pull and do nothing else. Docker Hub is `https://index.docker.io`
  (an image with no registry name in its reference, such as `team/app@sha256:...`, is on Docker Hub).
- A host may have several enabled profiles (each name is unique). *Which Projects may use this login* is *Every
  Project* (`bound_only` false, the default and what every profile saved before 0.8.26 is) or *Only the Products and
  Projects below* (`bound_only` true, rows in `n_package_registry_binding`; a Product covers its Projects). A bound
  profile with no rows left (its Projects were deleted) is usable by no Project, never by every one. Every change is
  in the profile's audit row (`scope: bound`, `+project <id> (<name>)`, `-product <id>`). A profile has no routing
  rules, no connection test and no No-Fix check: it is not a package source. Changing a profile's address needs its
  credential entered again.

What a scan does:

- When the scan is queued, the run's *Registry login* choice (`image_registry_id`: a profile id or `none`) is checked:
  an id must be an enabled OCI profile on the image's host that the scan's Project may use, else the scan is refused.
  With no choice (the API without the field, an older client) the only usable profile on the host is used, and
  several refuse the scan with a sentence that names `image_registry_id`. A Trivy Image scan definition may keep its
  login (`registry_login`); its runs, schedules and CI triggers use it. The profile is frozen with the scan by its
  name, id and host only (never the credential, the user name or the name of the setting that holds it), and the
  enqueue audit row names them. With no login the scan, its Job and its snapshot are exactly what they were.
- At dispatch the credential is read from its secret setting and written, for that attempt, as the Secret
  `secops-image-registry-<job>-<attempt>` (type `kubernetes.io/dockerconfigjson`, one host in `auths`; Docker Hub under
  `https://index.docker.io/v1/`). The Pod mounts only its `.dockerconfigjson` key, as `/etc/image-registry/config.json`
  (read-only, mode 0440), in the `scanner-trivy-image` container only, and `DOCKER_CONFIG=/etc/image-registry` (a plain
  value) points Trivy at it. Not an argument, not an environment value from a Secret, and never the intel feed's login
  (`feed-registry`), which an image scan never gets. The Trivy database download does not use it: it goes to another
  host.
- The Secret is deleted as soon as the pod is over (the Job completed or failed) or the job ends (done, cancelled, timed
  out, failed for good), not when the callback credential expires; the cleanup sweep retries it every minute until the
  API acknowledges the delete, and a dispatch that does not create the Job deletes it at once. If the profile was deleted,
  disabled, re-created or moved to another host after the scan was queued, is no longer open to the scan's Project, or
  its credential was cleared, the job fails with a sentence that says so and nothing is sent. Two profiles on one host
  never share a Secret: the attempt's Secret holds only the frozen profile's credential.
- The Pod carries `secops.io/image-registry: image-registry-<profile id>` (from the id, never the name). The label is
  per pod, so an image scan of an image on a registry that has a profile is never queued together with build-required
  SCA (Dependency-Check): the build sandbox runs repository code in the same pod and would share the registry's network
  rule. The scan is refused when it is queued, and a Job that has both is refused again when it is built and by admission;
  run the image scan on its own.
- Trivy Image always runs with `--config /dev/null`: in a scan that also checks out the repository the container's
  working directory is the repository, and its `trivy.yaml` (`insecure: true`, `server:`, `cache.backend`) must not
  decide how the registry login is used.

Private addresses: a registry on RFC 1918 or behind a VPN is not reachable through the public HTTPS policy. Copy
the image-registry NetworkPolicy template (`networkpolicy-5-image-registry-profile.template.yaml`) per profile id
(a draft, applied by the installation with the other overlays). Without it the scan fails with the sentence below.

Cluster steps for an image registry profile (07C-4; nothing here is applied by the application):

1. Note the profile's id: the number in the URL of its page under *Package Registries*. The pod label is
   `image-registry-<id>`, never the name.
2. A registry on the public internet needs no cluster change: the public HTTPS policy reaches it.
3. A registry on a private address: copy the template above as `scan-runner-image-registry-<id>.yaml`, put in the
   runner namespace, the id (name and label), the registry's address and port. If the registry's token service
   (`curl -sI https://<host>/v2/` shows `WWW-Authenticate: Bearer realm=...`) or its blob storage (a redirect to object
   storage on a pull) is on another private address, add one `ipBlock` for each. Apply it with the other K8S-2 overlays,
   before `networkpolicy-1` (the drafts' README gives the apply order, step 2).
4. Admission: the K8S-2 policy `scan-runner-build-sandbox` (`vap-build-sandbox.yaml` of the K8S-2 drafts)
   checks the login's place in the Job when it is bound (Warn first): the volume `image-registry-credential` is a
   `secops-image-registry-<job>-<attempt>` Secret that projects only `.dockerconfigjson` as `config.json`; only
   `scanner-trivy-image` mounts it, read-only at `/etc/image-registry`, without `subPath`; that container takes no
   `valueFrom` and no `envFrom`; the pod carries `secops.io/image-registry: image-registry-<id>` exactly when it has the
   volume; and a pod with the `build-sandbox` container has neither. The exact attempt, the Secret mode (0440) and where
   `DOCKER_CONFIG` points are checked by the application only. Evidence:
   the K8S-2 review.
5. RBAC: none new. The dispatcher already creates, reads and deletes Secrets in the runner namespace for the clone and
   callback credentials.

When the registry does not serve the image, the failed task says (the registry host only, no log text; the log viewer
has the rest): "The registry did not serve the image: it needs a credential this installation does not have for
<host>, or refused the one it has. Add or check the registry under Package Registries." It is chosen from Trivy's exit
code and its redacted last output (`unauthorized`, `denied`, `401`/`403`, `MANIFEST_UNKNOWN`), unless that output names the
vulnerability database, which keeps its own sentence.

Known limits (accepted at the MS-07C review):

- Log and report masking reads the profile's credential as it is **now**. A credential rotated after a scan ran is not
  masked in that scan's later logs; Trivy does not print the credential, and the runner's own redaction (`auth`,
  `registrytoken`, `Bearer`, a login in a URL) still applies.
- Any API error while the Job is being created deletes the attempt's image Secret at once. If the API had in fact created
  the Job before the error reached the application, its pod can wait in `ContainerCreating` for the missing Secret until
  the Job's deadline; that is an orphan Job, not a leak.
- Basic authentication can be sent to the registry's token realm (`WWW-Authenticate: Bearer realm=...`), which may be
  another host than the registry's (Docker Hub's `auth.docker.io`, a Harbor core service). That is how the Docker
  registry token flow works; use a read-only robot account for that reason.
- Quota: an image scan with a credential writes one more Secret per attempt, next to the clone and callback Secrets.
  It never shares a Job with the build sandbox (above), so an attempt writes at most three Secrets: clone, callback, and
  either the build sandbox's registry Secret or the image registry Secret. The image Secret goes as soon as the pod is
  over; the clone and callback Secrets stay until the callback credential is revoked or expires. `count/secrets: "40"`
  (in the runner namespace's quota) also counts the namespace's own Secrets (the feed login, image pull Secrets), so check
  it against the concurrency limit (`MANUAL_SCAN_MAX_CONCURRENT_JOBS`, one active job per Environment) and
  `count/jobs.batch: "20"` when either is raised.

To check on a live acceptance (the plan's 07C-5): the Secret exists while the Job runs and is mounted only in
`scanner-trivy-image`; after the job ends it is gone; `kubectl get job -o json` shows no credential, user name or setting
key and no `valueFrom`; the logs of every container hold no credential; with the profile disabled the same image fails with
the sentence; a bearer profile is accepted by Trivy 0.77.0 (the `registrytoken` field via `authn.DefaultKeychain`, plan section 8; the fallback is
`auth` with `<username>:<token>`).

## Scanner data updater (K8S-1)

One CronJob writes the scanner databases to the `scanner-db` volume; scans mount it read-only and download nothing
(user decision U-07). The command is `runner.py scanner-data-update` (`scan-runner/scanner_data_update.py`, behaviour in
`scan-runner/README.md`), the manifests are the K8S-1 drafts (`k8s-1-scanner-data-updater/`: apply order and
values to fill are in the README there; nothing is applied to a cluster by this repository). The runner image is the same one the
scans use, pinned by digest, so Trivy, OSV-Scanner and Dependency-Check are the versions whose data the scans read.

### What a scan may see on the volume

A scan Job mounts the volume read-only and only through five `subPath`s: `osv`, `trivy/db`, `trivy/java-db`,
`depcheck` and `maven` (`k8s_scan_job_service.py`; task A4 is the test that locks exactly these and the read-only mount;
`maven` is mounted only into the filesystem Trivy container in feed mode). Each is a relative
symbolic link to `gen/<component>/<id>/`; the updater is the only writer of the volume anywhere.

### The Maven POM repository (INT-09-MVN-B)

In feed mode Trivy runs with `--offline-scan` and reads a Maven project's parent POMs and BOMs only from its local Maven
repository. Without them the dependencies whose versions they manage are not found, and the scan page marks the result
incomplete. The updater keeps that repository as the `maven` component: POM files only, for the parents and BOMs listed in
its ConfigMap (`MAVEN_POM_SEEDS`, `groupId:artifactId:version`, separated by commas), with everything they manage and those
artifacts' dependencies, downloaded from `MAVEN_REPOSITORY_URL` (default `https://repo.maven.apache.org/maven2/`). Each POM
must match the repository's `.sha1`, which comes from the same host: it proves the transfer was not damaged, not who wrote
the POM (TLS authenticates the host; the content of a POM on Maven Central is written by third parties; there is no `.asc`
check). The scan Job mounts it read-only at `/tmp/.m2/repository`, which is where Trivy looks (its `HOME` is `/tmp`).

**Before you turn feed mode on:** the scan Job mounts the `maven` subPath read-only, and a volume that has no `maven`
(filled by hand with `export_scanner_db.py`, or before the updater has run once) leaves the Trivy container in
`CreateContainerConfigError` until the Job times out. Run the updater once (it makes the `maven` link, empty without seeds
or with `UPDATE_MAVEN=0`), or run `export_scanner_db.py` (it now makes an empty `maven/` when nothing is there; the updater
replaces an empty directory with its link, and leaves a directory with content alone).

- **What to list:** the parents and BOMs your Maven projects use, with their versions, for example
  `org.springframework.boot:spring-boot-starter-parent:2.1.6.RELEASE`. A scan marked incomplete tells you that a parent or BOM is
  missing; add it and the next run of the updater fetches it. The scan page lists what the runner found missing (the
  first 20 first-level parents and imported BOMs of the project's `pom.xml` files that the volume's Maven repository does not
  hold) and gives an administrator a **Copy as seed line** chip. The application never writes the ConfigMap; adding the line
  is a manual step:
  1. On the scan page copy the seed line. Add only coordinates you recognise as your own parents and BOMs: a repository can
     name any public coordinate, and the updater downloads whatever it is given.
  2. Add it to `MAVEN_POM_SEEDS` in the updater's ConfigMap **where your deployment keeps it**. If the
     deployment is managed through GitOps, edit the manifest in the GitOps repository and let the controller sync,
     because a `kubectl edit` is reverted by the next sync. The draft is `03-configmap.yaml` of the K8S-1 drafts. The line is
     comma-separated, at most 200 seeds; the updater refuses the whole run on a malformed seed, so paste the line as copied.
  3. The updater pod needs HTTPS to the Maven repository's host (`MAVEN_REPOSITORY_URL`, Maven Central by default); add it
     to the egress variant you use. Scan pods need nothing new.
  4. Wait for the nightly CronJob, or start one run by hand (the "First run" command below; an operator action). The
     scanner data updater card on Job Health shows the run; the generation's `.secops-maven.json` lists what was fetched,
     what is missing and what was refused.
  5. Run the scan again. The note and the list disappear when the repository now holds the parents. If the note stays and the
     list is empty, the missing version comes from somewhere the runner cannot read (a profile, a range, a property set
     outside the repository) or from a parent chain the updater left `pending`: look at `.secops-maven.json`.
- **Network:** the updater pod needs HTTPS to the Maven repository's host (add it to the egress variant you use). Scan
  pods need nothing new.
- **Size:** one Spring Boot parent opens to about 4,700 POMs (about 40 MB); the first fill took about 40 minutes at
  two POMs a second, a refresh with nothing new a few seconds (measured 2026-10-17, Spring Boot 2.1.6).
- **Budgets:** at most 12000 requests a run, about 6000 POMs (every request counts: a POM and its `.sha1` are two, a 404 or a refused POM
  one or two, a retry one more), four requests a second, 1 GiB in all. A first fill that needs more is published in parts,
  and each night continues. A `429` with a long `Retry-After` (also a 5xx, a redirect, a 401/403) stops the step for the
  night (the CronJob shows as failed); what was verified before it is published only when it holds at least as many POMs
  as the live generation, otherwise the live generation stays untouched.
- **Rollback:** `--rollback=maven` is undone by the next nightly run: `maven` has no feed sequence to hold, so the run
  builds the seeds' closure again and publishes it, unless `MAVEN_POM_SEEDS` (or `UPDATE_MAVEN`) changed meanwhile.
- **Space and memory:** a POM the live generation has is hard-linked into the next one. Where the volume refuses a hard
  link (EPERM) it is copied, so every generation kept holds a full copy. The step keeps one parsed model per POM of the
  closure in memory, so the pod's memory need grows with the POM count; the RSS of the 4671-POM fill was not recorded.
  The draft CronJob's limit is 6Gi, and its comment says 2Gi is enough only while Dependency-Check is off and the seed set
  is small: watch for `OOMKilled` with a large one.
- **`UPDATE_MAVEN=0` or no seeds:** the updater still keeps an empty `maven` generation, so a feed-mode scan's `subPath`
  exists. `.secops-maven.json` in the generation lists the seeds, what is missing and what was refused. Everything else on it
(`gen/`, `.stage/`, `.state/`, `.cache/`, `.lock/`, `.trash/`) is the updater's. A pod that starts reads the generation
its link pointed at when its container started, to the end, even if the link moves meanwhile.

### First run

1. Apply the drafts in the README's order on a test cluster first (`mscan`), with the CronJob suspended, and run the
   storage conformance Job: the class must give symbolic links, rename over a link, `fsync`, and ideally `flock`.
2. Start one run by hand: `kubectl -n <runner namespace> create job scanner-data-first --from=cronjob/scanner-data-updater`.
3. Read its log. A healthy first run ends with the generation table: one live generation per component
   (`osv`, and `trivy-db` / `trivy-java-db` once the signed feed manifest carries a `trivy-db` section), and exit 0. Until
   that section exists (U-09) the Trivy steps log `nothing_to_do`: that is not a failure, and Trivy scans in feed mode stay
   closed meanwhile. A volume filled by hand before has `osv`, `trivy/db`... as real directories: the step refuses them and
   touches nothing; move them aside by hand while no scan runs, then run again.
4. From a pod that mounts the volume (read-only is enough) check `ls -l /db /db/trivy` (the links), `du -sh /db/gen/*`
   (correct the size estimates in the README, section 1.2), and that a test scan with
   `MANUAL_SCAN_SCANNER_DB_VOLUME=pvc/scanner-db` downloads nothing and shows a fresh `db_version`.
5. Only then set `suspend: false`.

### Where it says what happened

- **The log** of each Job: one line per step (`updated`, `unchanged`, `nothing_to_do`, `held`, `disabled`, `failed`) and the
  generation table at the end (component, id, age, live, deletable). No line holds the licence key or a registry token.
- **`/db/.state/status.json`**: per component the live generation, the last result and message, the source it came from
  (feed sequence; for Trivy the registry digest, layer digest and `created`), `drift`, and after a rollback
  `rolled_back_from`, `rolled_back_at` and `skip_through_sequence`. Also the last run's id, host, times and result.
- **`/db/.state/history.jsonl`**: one line per update run and per rollback (who ran, when, which generation, which message).
- **`/db/gen/<component>/<id>/.complete`**: every file of that generation with size and SHA-256, and its source. A rerun
  compares the live generation with it.
- Exit codes: 0 done (or another run held the lock), 1 a step failed / a live generation drifted / a rollback did not
  happen, 2 the invocation or a setting is wrong and nothing was done (the message names the setting).

### Roll back

`kubectl -n <runner namespace> create -f ops/job-rollback.yaml` (of the K8S-1 drafts) after setting its
component (and `--to=<generation id>`, from the table or `ls /db/gen/<component>`; without it the newest generation older
than the live one). The Job takes the lock, refuses a generation that has no `.complete` or whose files changed, and moves
the link in one rename; running scans keep reading what they had. Afterwards the next update does not apply the package it
rolled back from: OSV waits for a feed sequence above the one rolled back from, Trivy additionally holds the registry
digest rolled back from until the feed names another. Generations are kept at least `KEEP_GENERATIONS` (3) and 48 hours
(`MIN_GENERATION_AGE_HOURS`) after they were replaced, so a rollback has somewhere to go for two days at least.

### Drift

Every run re-checks the live generation of each component against its `.complete`. A difference prints
`DRIFT generation <component>/<id>: <file> changed|is missing|is not in .complete`, fails the run (exit 1) and builds the
component again from the feed. Nothing but the updater writes there, so drift means a hand edit, a damaged volume, or a
second writer: look at who mounted the volume read-write (the admission policy `scanner-data-jobs` denies it for any pod but
the updater's once it is on Deny). Separately, the application warns when the CronJob's `status.lastSuccessfulTime` is more
than 36 hours old (task A5), and the existing database age rules (7 days; Dependency-Check 30) stay as a second guard.

### The lock

`/db/.lock/updater.lock` (`flock`); on a file system without it, the lease directory `/db/.lock/lease/` with a heartbeat
renewed every minute and taken over after 15 minutes without one. It covers the CronJob, a Job started by hand and a
rollback. An update that finds the lock held exits 0 ("another run holds the lock"); a rollback exits 1 and changed nothing.
`concurrencyPolicy: Forbid` alone would not cover the hand-started Jobs. A pod killed mid-run leaves a `.stage/<run>/`
directory that the next run removes after `STALE_STAGE_HOURS` (6); scans never see it.

### RBAC the application needs (task A5)

The updater itself needs no Role (its ServiceAccount has no token mounted). The application's own ServiceAccount, the one
that creates scan Jobs in the runner namespace, additionally needs **`get` and `list` on `batch/cronjobs`** in that
namespace, so the readiness page and Job Health can read the updater CronJob's `status.lastSuccessfulTime`. Until the
rule exists that signal cannot be read; the database age rules still apply. Read access only: the
application never changes the CronJob. The rule is a cluster change, made with the other cluster manifests (task A8).

### Trivy databases and the registry front

The Trivy steps pull `aquasecurity/trivy-db` and `aquasecurity/trivy-java-db` from the feed's registry front, by the digest
in the signed manifest, with the licence key as the registry password (`REGISTRY_USERNAME`, default `licence`, is only a
name). The front is the feed's own host unless the ConfigMap's `REGISTRY_FRONT` says another; the updater's egress must reach
that one host. A 401 or 402 from the front ends the run's requests to it (check the licence state first), and a layer that is
not the signed one is refused before it is unpacked. No registry login file is written to the pod: `--docker-config-dir` is
accepted for compatibility and unused.

## UI and API entry points

Scans has its own sidebar section: Scan history, Run scan and API integration.
Canonical endpoints are `POST /api/v2/scans/` (token scope `scan`) and
`GET /api/v2/scans/<id>/` (scope `read`). Legacy manual-scans URLs remain
compatible. A 201 response records the request, not execution success; consumers
must inspect the returned job status and poll for task/report results.

Two triggers queue scans without a person: a project's scan schedule (requester
`Scan schedule #<id>`) and, since INTG-09 part E, a connection's push/tag webhook
(requester and audit actor `Webhook <connection>`, audit action
`webhook_scan_enqueued`). The webhook trigger is off unless the installation's
`INTEGRATION_WEBHOOKS_ENABLED`, the connection's webhook switch, its scan switch and
`MANUAL_SCAN_ENABLED` are all on. It goes through the same `prepare_and_enqueue`,
active slot and queue limit as a manual run, scans only Environments whose stored
address is on that connection, and starts at most 20 scans per connection per hour
(`docs/deployment-network.md`, "Inbound: provider webhooks").

## Runner terminal logs

Scan detail exposes container stdout/stderr through
`GET /scans/<id>/logs.json?container=<name>` to project maintainers/owners and
administrators. The default selection prefers a running or failed container.
The service reads only pods owned by the recorded Kubernetes Job UID, with
200 lines / 64 KiB per response and timestamped output. The existing dispatcher
Role of the base manifests already includes pods and pods/log reads
(`pods` get/list, `pods/log` get); the binding that grants it to the dashboard's service account in the runner
namespace carries the same rules.

When a Job fails, the reconcile sweep also reads the pod's container statuses
(`pods` get/list is enough; `pods/log` is not needed) and records on the scan
which container failed, its exit code and reason, and one sentence for what a
known exit code means (`services/scan_diagnostics_service.py`: Semgrep, Trivy,
OSV-Scanner, git in the checkout, the uploader, OOMKilled, an image that cannot
be pulled, a Job stopped at its deadline). Without that permission the Job
condition stays the scan's message and the refusal is logged once per process.
A runner image built from 2026-10-01 on also delivers a failed scanner's exit
code and last output through the callback itself (`scanner_error`), so the
reason arrives even where pods cannot be read.

The panel supports five-second polling, follow/pause, refresh and copy.
Output is plain text; known credential values and common credential patterns
are masked. Pattern masking does not guarantee removal of arbitrary secrets
printed by repository build commands; access remains maintainer-only.
The masked tail is stored in the PostgreSQL `manual_scan_log_archive` table
when read, with a configurable 30-day default retention, so the detail view
can still show output after Job/pod TTL cleanup. A scan that never dispatched
shows its recorded dispatch error and an explicit no-runner message instead.
