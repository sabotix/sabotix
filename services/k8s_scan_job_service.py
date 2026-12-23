"""Kubernetes Job manifests for manual scans, and the API client that submits them.

Two halves, deliberately separable:

* `build_job_manifest()` is a pure function. It is the deployment contract for
  the runner, so it is fully unit-testable without a cluster and is asserted by
  tests rather than reviewed by eye.
* `K8sApiClient` is a thin REST client over the in-cluster service account. It
  takes a pluggable transport so tests never open a socket.

Pod shape, and why:

  initContainers: [checkout, scanner…]
  containers:     [uploader]

`initContainers` run in order and the main container runs last, which is the
sequencing this job needs: the checkout has to finish before any scanner reads
the tree, and the uploader has to run after every scanner. A plain set of
parallel containers could not express that.

The cost of that shape is that a failing init container fails the pod, which
would let one crashing scanner withhold another scanner's report. So each
scanner runs through the runner image's `run-scanner` entrypoint, which records
*its own* outcome (exit code, error, report path) into the shared workspace and
exits 0 unless the scanner could not be started at all. Independence is then by
construction for scanner failures, and a pod that dies without leaving a record
is handled server-side (reconcile), which is the only place that can tell the
difference between "the scanner found nothing" and "the scanner never ran".

Credentials are mounted as files, never as environment variables, and only into
the container that needs them: the checkout container gets the clone credential,
the uploader gets the callback credential, and the scanner containers get
neither. A scanner that runs repository-provided build metadata (Phase 07) will
need its own review for exactly this reason.
"""

import json
import logging
import os
import re

from services import k8s_job_render as render
from services import manual_scan_service as ms
# RUNNER-01 part 4.1: the Kubernetes half (names, mount paths, labels, entry points, security contexts, the renderer and
# the admission rules) lives in `k8s_job_render`, standard library only, so part 4.2 can move it into the runner. The
# names stay importable from here, unchanged.
from services.k8s_job_render import (  # noqa: F401  (re-exported: callers read them as `k8s.<name>`)
    ALLOWED_SECRET_VOLUMES, BUILD_DEPS_PATH, BUILD_DEPS_SUBPATH, BUILD_REGISTRY_VOLUME_NAME, BUILD_SANDBOX_CONTAINER,
    BUILD_VOLUME_NAME, CALLBACK_VOLUME_NAME, CLONE_VOLUME_NAME, COMPONENT_VALUE, DAST_LOGIN_MOUNT, DAST_LOGIN_PATH,
    DAST_LOGIN_VOLUME, DAST_SPEC_MOUNT, DAST_SPEC_PATH, DAST_SPEC_VOLUME, DEPCHECK_DB_SUBPATH, FEED_CREDENTIAL_CONTAINERS,
    FEED_REGISTRY_FILE, FEED_REGISTRY_MOUNT, FEED_REGISTRY_PATH, FEED_REGISTRY_SECRET_KEY, FEED_REGISTRY_VOLUME_NAME,
    GRYPE_DB_PATH, GRYPE_DB_VOLUME_NAME, IMAGE_CREDENTIAL_CONTAINERS, IMAGE_REGISTRY_FILE, IMAGE_REGISTRY_MOUNT,
    IMAGE_REGISTRY_PATH, IMAGE_REGISTRY_SECRET_KEY, IMAGE_REGISTRY_SECRET_TYPE, IMAGE_REGISTRY_VOLUME_NAME,
    LABEL_ATTEMPT, LABEL_BUILD_REGISTRY, LABEL_BUILD_SANDBOX, LABEL_COMPONENT, LABEL_IMAGE_REGISTRY, LABEL_JOB_ID,
    LABEL_KIND, LABEL_MANAGED_BY, LABEL_NUGET_FEED_PREFIX, LABEL_NUGET_PUBLIC, MANAGED_BY_VALUE,
    MAVEN_REPOSITORY_SUBPATH, POD_TTL_SECONDS_AFTER_FINISHED, REGISTRY_CA_CONTAINERS, REGISTRY_CA_MOUNT,
    REGISTRY_CA_MOUNT_PATH, REGISTRY_CA_VOLUME_NAME, RUNNER_CHECKOUT_COMMAND, RUNNER_DIR, RUNNER_RUN_SCANNER_COMMAND,
    RUNNER_TOOLS_CONTAINER, RUNNER_TOOLS_VOLUME, RUNNER_UPLOADER_COMMAND, SANDBOX_FORBIDDEN_VOLUMES,
    SANDBOX_RESOLVE_COMMAND, SANDBOX_TEST_ONLY_FLAG, SANDBOX_TMP_VOLUME_NAME, SCANNER_CONTAINER_NAMES,
    SCANNER_DB_SUBPATHS, SCANNER_DB_VOLUME_NAME, SECRET_VOLUME_MAX_MODE, SEMGREP_RULES_VOLUME_NAME, ZAP_ALLOWED_MOUNTS,
    ZAP_HOME_SEED_CONTAINER, ZAP_HOME_SEED_PATH, ZAP_HOME_VOLUME, ZAP_SCANNER, ZAP_WORK_VOLUME, _NUGET_FEED_LABEL,
    _build_sandbox_violations, _dast_spec_violations, _dast_violations, _feed_registry_violations,
    _grype_db_violations, _hardened_security_context, _image_registry_violations, _nuget_label_keys,
    _pod_security_context, _registry_ca_violations, _zap_home_seed_violations, admission_violations,
    admission_violations_for, build_registry_secret_name, callback_secret_name, clone_secret_name,
    dast_login_secret_name, dast_spec_config_map_name, image_registry_secret_name, job_labels, job_name,
    registry_ca_secret_name, render_job_manifest)
from services.setting_registry import default_of as _registry_default
from utils.errors import N_

logger = logging.getLogger(__name__)

CLONE_SECRET_MOUNT_PATH = '/var/run/secrets/secops-clone'
CALLBACK_SECRET_MOUNT_PATH = '/var/run/secrets/secops-callback'
WORKSPACE_PATH = '/workspace'
SOURCE_PATH = '/workspace/src'
REPORTS_PATH = '/workspace/.reports'

DEFAULT_WORKSPACE_SIZE_LIMIT = _registry_default('MANUAL_SCAN_WORKSPACE_SIZE_LIMIT')   # SET-02
#: `/tmp` holds the scanner's cache, and `_trivy_argv()` points Trivy's
#: `--cache-dir` at it. Trivy's vulnerability database alone is well over a
#: gigabyte once extracted, so the old 512Mi cap did not fail the scan with a
#: reason -- it failed the DB download with `no space left on device`, on every
#: scan, in a volume nobody could resize without editing this file.
DEFAULT_TMP_SIZE_LIMIT = _registry_default('MANUAL_SCAN_TMP_SIZE_LIMIT')


class K8sError(Exception):
    """The Kubernetes API refused or could not answer."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


#: Submitted (scan) exit codes that mean "the scan completed and reported
#: findings", not "the scanner failed".
SCANNER_FINDINGS_EXIT_CODES = {
    'Trivy': (),
    'Semgrep': (1,),
    'OSV-Scanner': (1,),
    'Syft': (),
    'Dependency-Check': (),
    'Trivy Image': (),
    # SCANCFG-01 phase 3: `--exit-code 0` is always in the argument list, so a finding never changes the exit code;
    # Gitleaks' own failure (a bad configuration, an unreadable tree) is 1 and is a failed scan.
    'Gitleaks': (),
    # MS-GRYPE-01: `--fail-on` is never passed (and is a protected flag), so a finding never changes the exit code; every
    # other code (the database could not be loaded, too old, no space left) is a failed scan.
    'Grype': (),
    # DAST-20-B: zap-baseline.py and zap-full-scan.py exit 1 on a FAIL and 2 on a WARN (2 never with -I); 3 is a
    # failure, 78 the runner's "the target did not answer" (scan_diagnostics_service.ZAP_EXIT_CODES).
    'ZAP': (1, 2),
}


#: RUNSCAN-01: the `--scanners` value of every Trivy run, filesystem and image. The argument list and the scope the
#: import declares (`declared_scan_scope`) read this one constant, so a vulnerability run closes only vulnerability
#: findings of its stream, never a licence, secret or misconfiguration finding (FDI-08 / FDI-R6). `--scanners` is a
#: protected flag (`scan_definition_service._TRIVY_PROTECTED`): no definition changes it.
TRIVY_SCANNERS = 'vuln'


def declared_scan_scope(scanner):
    """RUNSCAN-01: the scan classes a task of `scanner` declares to its import (`ImportService.reimport_scan`'s
    `scan_scope`): Trivy's `--scanners` value for Trivy and Trivy Image. None for every other scanner: it declares
    nothing and the parser's own evidence decides (a single-class report closes in its own class)."""
    return TRIVY_SCANNERS if scanner in ('Trivy', 'Trivy Image') else None


def _snapshot_value(job, settings, key, fallback):
    snapshot = getattr(job, 'config_snapshot', None) or {}
    if key in snapshot:
        return snapshot[key]
    if settings is None:
        return fallback
    return getattr(settings, key, fallback)


#: AIR-06: where Trivy keeps its databases and scan cache, in both `fs` and `image` mode, so an offline database can be
#: mounted in one place (`db/`, `java-db/`); OSV-Scanner 2.x's offline databases (`osv-scalibr/<ecosystem>/all.zip`).
TRIVY_CACHE_DIR = '/tmp/trivy-cache'
OSV_DB_PATH = '/db/osv'
#: The scanners that read a vulnerability database from the volume whenever it is set (AIR-06). Dependency-Check reads
#: it only in feed mode (INT-09 part 9, review F1): `uses_scanner_db_volume`.
DB_SCANNERS = ('Trivy', 'Trivy Image', 'OSV-Scanner')
#: INT-09 part 9: where Dependency-Check's database is mounted (the volume's `depcheck/` directory, read-only: `data/`
#: is the H2 database the updater builds, `feed/` the feed's files it builds it from), and where the scan keeps its
#: own copy. K5 = 2 until a read-only H2 open is verified on a cluster: the runner copies `data/` into
#: DEPCHECK_DATA_PATH (inside /tmp, so under MANUAL_SCAN_TMP_SIZE_LIMIT) before Dependency-Check starts.
DEPCHECK_DB_PATH = '/db/depcheck'
#: INT-09-MVN-B (owner decision t54): the volume's Maven POM repository (the updater's `maven` generation), mounted
#: read-only where Trivy looks for its local Maven repository. Trivy 0.77.0 still has no CLI flag or environment
#: variable for it (`aquasecurity/trivy` `v0.77.0`, `pkg/dependency/parser/java/pom/{parse,settings}.go`: reads
#: `<localRepository>` from `settings.xml`, else `filepath.Join(os.UserHomeDir(), ".m2", "repository")`), and a scan
#: container's HOME is /tmp (measured on 0.74.0: internal review evidence INT-09, case 3b). Only the
#: filesystem Trivy container, only in feed mode.
TRIVY_MAVEN_REPOSITORY_PATH = '/tmp/.m2/repository'
#: The volume's name, its `depcheck` and `maven` sub-paths and the five `SCANNER_DB_SUBPATHS` are in `k8s_job_render`.
DEPCHECK_DATA_PATH = '/tmp/depcheck-data'
#: INT-09 part 9, section 1: every switch that would send a Dependency-Check scan to a host. `--noupdate` skips the NVD,
#: KEV, RetireJS and hosted suppressions updates (the updater put them in the database); the others turn off the
#: analyzers that ask a service at scan time (Central, OSS Index, npm/Yarn/pnpm audit), the version check, and the
#: analyzers that run a tool which can download (Go, Bundler-Audit, mix_audit). No address of any kind is passed.
DEPCHECK_OFFLINE_FLAGS = (
    '--noupdate',
    '--disableCentral',
    '--disableOssIndex',
    '--disableNodeAudit',
    '--disableYarnAudit',
    '--disablePnpmAudit',
    '--disableVersionCheck',
    '--disableGolangMod',
    '--disableGolangDep',
    '--disableBundleAudit',
    '--disableMixAudit',
)
#: trivy-java-db's schema version: the tag a mirrored Java database is pulled by.
TRIVY_JAVA_DB_SCHEMA = 1


def java_db_repository(db_repository):
    """The Java database's repository in the same mirror as `db_repository` (`<prefix>/trivy-db[:tag]` ->
    `<prefix>/trivy-java-db:1`).

    Trivy downloads the Java database separately, from ghcr.io unless told otherwise; a mirror that only covers the
    main database still reaches the internet on the first Java project. A mirror not named like Trivy's own cannot be
    paired, and is refused rather than half-used.
    """
    base = str(db_repository or '').strip().split('@', 1)[0]
    slash, colon = base.rfind('/'), base.rfind(':')
    if colon > slash:
        base = base[:colon]
    prefix, _, name = base.rpartition('/')
    if name != 'trivy-db':
        raise ms.ManualScanConflict(
            N_('MANUAL_SCAN_TRIVY_DB_REPOSITORY must name a trivy-db repository (<registry>/<path>/trivy-db[:tag]) so '
               'the Java database can come from the same mirror; got %(value)s.'), value=repr(db_repository))
    return f'{prefix + "/" if prefix else ""}trivy-java-db:{TRIVY_JAVA_DB_SCHEMA}'


#: INT-08 part 4 (K7 a): Trivy's login for the intel feed's registry front. The installation creates a
#: `kubernetes.io/dockerconfigjson` Secret in the runner namespace and names it in `MANUAL_SCAN_FEED_CREDENTIAL_SECRET`
#: (the same Secret the runner ServiceAccount's `imagePullSecrets` names, K11 a). Its `.dockerconfigjson` key is mounted
#: read-only as FEED_REGISTRY_PATH/config.json, on the filesystem Trivy container only, and `DOCKER_CONFIG` (a plain
#: value) points Trivy there. The licence key is never in the Pod spec: no `secretKeyRef` (admission refuses every one)
#: and no argument. HOME is /tmp, an emptyDir, so `~/.docker` is not a place a Secret can be mounted; hence a path of its
#: own. Never on the image scan: it pulls images from any registry, and the feed login has no business in that
#: container (`assert_scanner_data_allowed` refuses an image scan whose database would need it). This replaced INT-09
#: part 6's `TRIVY_USERNAME` / `TRIVY_PASSWORD` environment variables before they ever went live. The volume's name,
#: path, key, file, mount and container, and SECRET_VOLUME_MAX_MODE, are in `k8s_job_render`.
FEED_REGISTRY_ENV = {'name': 'DOCKER_CONFIG', 'value': FEED_REGISTRY_PATH}

#: MS-07C (owner decision t58): the login Trivy Image uses for a private image registry. It is the one a registry profile
#: of the installation (Package Registries, ecosystem `oci`) holds, written for each attempt as a
#: `kubernetes.io/dockerconfigjson` Secret with exactly one host in it, mounted read-only as
#: IMAGE_REGISTRY_PATH/config.json in the image scan container only, with `DOCKER_CONFIG` (a plain value) naming the
#: directory. The Secret is deleted when the job ends. Neither the feed login (`feed-registry`, which the image scan
#: never gets) nor the credential itself is ever in the Pod spec: no `secretKeyRef`, no argument, no `valueFrom`. The
#: volume's name, path, key, file, Secret type, mount and container, and the pod label LABEL_IMAGE_REGISTRY, are in
#: `k8s_job_render`.
IMAGE_REGISTRY_ENV = {'name': 'DOCKER_CONFIG', 'value': IMAGE_REGISTRY_PATH}

#: REG-CA-01 part 2: the CA certificates of the registry profiles a Job's containers talk to (Package Registries,
#: `NativePackageRegistry.ca_bundle_pem`). A certificate is public, but the file is still the attempt's own: one Opaque
#: Secret with one key, read live at dispatch, mounted read-only at REGISTRY_CA_MOUNT_PATH in `build-sandbox`
#: (`--ca-file`) and `scanner-trivy-image` (`SSL_CERT_DIR`, a plain value) and nowhere else. A Job whose profiles have no
#: CA gets none of this and is byte for byte what it was. The volume's name, mount path, mount and containers are in
#: `k8s_job_render`.
REGISTRY_CA_SECRET_KEY = 'ca.pem'
REGISTRY_CA_FILE = f'{REGISTRY_CA_MOUNT_PATH}/{REGISTRY_CA_SECRET_KEY}'
#: Go reads every file of each `SSL_CERT_DIR` entry, so the system directory stays first and the runner image needs no change.
REGISTRY_CA_ENV = {'name': 'SSL_CERT_DIR', 'value': f'/etc/ssl/certs:{REGISTRY_CA_MOUNT_PATH}'}
_PEM_CERTIFICATE = re.compile(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', re.DOTALL)


def registry_ca_certificates(pem):
    """The certificates of one PEM text, each normalised (body without whitespace, 64 characters a line), in order.
    Text between certificates is dropped. [] when the text holds none."""
    out = []
    for body in _PEM_CERTIFICATE.findall(str(pem or '')):
        flat = ''.join(body.split())
        if not flat:
            continue
        lines = [flat[i:i + 64] for i in range(0, len(flat), 64)]
        out.append('-----BEGIN CERTIFICATE-----\n' + '\n'.join(lines) + '\n-----END CERTIFICATE-----\n')
    return out


def registry_ca_secret_data(pems):
    """The registry CA Secret's data: every certificate of the given PEM texts once (the same CA pasted into two profiles
    is one entry), as one `ca.pem`. None when there is no certificate, which means no Secret and no mount."""
    seen = set()
    certificates = []
    for pem in pems or ():
        for certificate in registry_ca_certificates(pem):
            if certificate not in seen:
                seen.add(certificate)
                certificates.append(certificate)
    if not certificates:
        return None
    return {REGISTRY_CA_SECRET_KEY: ''.join(certificates)}


def registry_ca_plan_volume():
    """RUNNER-01 4.1: the registry CA volume as the plan names it (the attempt's `registry-ca` credential, mode 0440)."""
    return {'name': REGISTRY_CA_VOLUME_NAME, 'type': render.VOLUME_CREDENTIAL,
            'credential': render.CREDENTIAL_REGISTRY_CA, 'mode': SECRET_VOLUME_MAX_MODE}


def registry_ca_volume(secret):
    """The Pod volume holding the registry CA certificates: the attempt's Secret, mode 0440."""
    return render.render_volume(registry_ca_plan_volume(),
                                {'secret_names': {render.CREDENTIAL_REGISTRY_CA: secret}})


def image_registry_label(profile_id):
    """`image-registry-<id>` from the profile's database id; None for a missing or unusable id (as `registry_label`)."""
    if isinstance(profile_id, bool) or not isinstance(profile_id, int) or profile_id < 1:
        return None
    return f'image-registry-{profile_id}'


def image_registry_plan(job, attempt=None):
    """What the image scan of this job's attempt brings of the registry login, from the job's frozen snapshot: the
    profile's name, the image's registry host, the pod label and the name of the attempt's Secret. None when the scan
    froze no profile (an image on a registry with none), which leaves the Job exactly as it was. The credential is not
    read here."""
    snapshot = getattr(job, 'config_snapshot', None) or {}
    name = str(snapshot.get('image_registry_profile') or '').strip()
    if not name:
        return None
    label = image_registry_label(snapshot.get('image_registry_id'))
    if label is None:
        raise ms.ManualScanConflict(
            N_('The image registry profile %(name)s was frozen with this scan without its identity, so the image scan '
               'cannot be given its network rules. Queue the scan again.'), name=name)
    attempt = job.attempt if attempt is None else int(attempt)
    return {'profile': name, 'host': str(snapshot.get('image_registry_host') or ''), 'label': label,
            'profile_id': snapshot.get('image_registry_id'),
            'secret_name': image_registry_secret_name(job.id, attempt)}


def image_registry_secret_data(profile, host, credential):
    """The attempt's Secret data: a Docker `config.json` with one host. Basic authentication is the `auth` field
    (base64 of `user:credential`), bearer the `registrytoken` field. `host` is the registry the image names, as the key
    of `auths` (Docker Hub's legacy address for Docker Hub); no other host is in the file."""
    import base64
    import json
    entry = {}
    if (profile or {}).get('auth_type') == 'bearer':
        entry['registrytoken'] = str(credential)
    else:
        pair = f"{(profile or {}).get('username') or ''}:{credential}".encode()
        entry['auth'] = base64.b64encode(pair).decode()
    return {IMAGE_REGISTRY_SECRET_KEY: json.dumps({'auths': {ms.image_registry_config_key(host): entry}})}


def image_registry_plan_volume():
    """RUNNER-01 4.1: the image registry login volume as the plan names it (the attempt's `image-registry` credential,
    only its `.dockerconfigjson` key as `config.json`, mode 0440)."""
    return {'name': IMAGE_REGISTRY_VOLUME_NAME, 'type': render.VOLUME_CREDENTIAL,
            'credential': render.CREDENTIAL_IMAGE_REGISTRY, 'mode': SECRET_VOLUME_MAX_MODE,
            'items': [{'key': IMAGE_REGISTRY_SECRET_KEY, 'path': IMAGE_REGISTRY_FILE}]}


def image_registry_volume(secret):
    """The Pod volume holding the image registry login: only the `.dockerconfigjson` key, as `config.json`, mode 0440."""
    return render.render_volume(image_registry_plan_volume(),
                                {'secret_names': {render.CREDENTIAL_IMAGE_REGISTRY: secret}})


def feed_registry_secret(job, settings=None):
    """The Secret whose registry login the filesystem Trivy container gets, or '' when it gets none.

    The Secret is the one the job froze while the intel feed was on and its Trivy database mirror was the feed's own
    registry front (`manual_scan_scm_service.build_config_snapshot`); never the live setting, so a job queued before,
    or with the feed off, keeps the Job it had. Only a database that is pulled gets it: with no mirror (ghcr.io) or an
    offline volume the login goes nowhere."""
    secret = str((getattr(job, 'config_snapshot', None) or {}).get('feed_credential_secret') or '').strip()
    if not secret or not str(_snapshot_value(job, settings, 'trivy_db_repository', '') or '').strip():
        return ''
    if ms.parse_scanner_db_volume(_snapshot_value(job, settings, 'scanner_db_volume', '')):
        return ''
    return secret


def feed_registry_plan_volume(secret):
    """RUNNER-01 4.1: the feed login volume as the plan names it: a provided Secret (the one the job froze, never written
    per attempt), only its `.dockerconfigjson` key as `config.json`, mode 0440."""
    return {'name': FEED_REGISTRY_VOLUME_NAME, 'type': render.VOLUME_PROVIDED,
            'source': {'kind': render.SOURCE_SECRET, 'name': secret}, 'mode': SECRET_VOLUME_MAX_MODE,
            'items': [{'key': FEED_REGISTRY_SECRET_KEY, 'path': FEED_REGISTRY_FILE}]}


def feed_registry_volume(secret):
    """The Pod volume holding the feed login: only the `.dockerconfigjson` key, as `config.json`, mode 0440."""
    return render.render_volume(feed_registry_plan_volume(secret), {})


#: K10 a: what MANUAL_SCAN_TRIVY_TIMEOUT may hold (Go's duration syntax, the subset Trivy's --timeout needs).
_TRIVY_TIMEOUT = re.compile(r'^(?=\d)(\d+h)?(\d+m)?(\d+s)?$')


def _trivy_timeout_flags(job, settings):
    """`--timeout <value>` while MANUAL_SCAN_TRIVY_TIMEOUT is set (frozen with the job), else nothing: an empty setting
    keeps Trivy's own default (5 minutes) and the arguments the Job always had."""
    value = str(_snapshot_value(job, settings, 'trivy_timeout', '') or '').strip()
    if not value:
        return []
    if not _TRIVY_TIMEOUT.match(value):
        raise ms.ManualScanConflict(
            N_('MANUAL_SCAN_TRIVY_TIMEOUT is not a duration such as 15m or 1h: %(value)s.'), value=repr(value))
    return ['--timeout', value]


#: RUNSCAN-06a (INT-09 review 087b had them feed-mode-only): what every Trivy run switches off, feed mode or not.
#: Checked against Trivy 0.77.0, the version `scan-runner/` pins (`aquasecurity/trivy` `v0.77.0`,
#: `pkg/flag/scan_flags.go` and `pkg/notification/notice.go` `RunUpdateCheck`): `--skip-version-check` (check.trivy.dev,
#: the version notice) and `--disable-telemetry` (the same host, the usage ping; `RunUpdateCheck` skips the request to
#: `https://check.trivy.dev/updates` only when both flags are true). Production scan jobs 31 and 32 (2026-12-10, feed
#: off) ended with "Version 0.77.0 of Trivy is now available" because they were off. Neither changes a result.
TRIVY_ALWAYS_FLAGS = ('--skip-version-check', '--disable-telemetry')
#: What a Trivy run adds only in feed mode (INT-09 review 087b), so that no address but the feed's (and the database
#: registry K2 keeps) is contacted: `--offline-scan` (no API lookups to identify Java dependencies, Maven Central among
#: them; unchanged in Trivy 0.77.0, `pkg/flag/scan_flags.go` and `pkg/dependency/parser/java/pom/parse.go`). The offline
#: database volume adds it too (`_trivy_database_flags`), feed mode or not.
#: `--offline-scan` has a price for Maven (measured on 0.74.0, internal review evidence INT-09;
#: warning text and offline skip verified unchanged in Trivy 0.77.0, `pkg/dependency/parser/java/pom/{parse,artifact}.go`): a
#: dependency whose version comes from a parent POM or an imported BOM (spring-boot-starter-parent, a Quarkus platform
#: BOM) is not resolved, nor its subtree, and the transitive dependencies of explicitly versioned ones are missed
#: too. Trivy logs `WARN [pom] Dependency version cannot be determined`, exits 0 and the report looks clean. The runner
#: counts that warning and the scan page marks the task incomplete (INT-09-MVN-C, scan-runner/runner.py
#: `MAVEN_VERSION_WARNING`). INT-09-MVN-B gives Trivy the volume's POM repository (`TRIVY_MAVEN_REPOSITORY_PATH`), filled
#: by the updater for the parents and BOMs the installation lists; what that repository lacks is still marked incomplete.
#: That price is why it stays out of a run with the feed off.
TRIVY_FEED_ONLY_FLAGS = ('--offline-scan',)
#: Syft asks toolbox-data.anchore.io for the latest release at the end of every run; `SYFT_CHECK_FOR_APP_UPDATE=false`
#: (`check-for-app-update` of its config, Syft 1.52.0) stops that request. On every Syft container (RUNSCAN-06a), feed
#: mode or not.
SYFT_ENV = {'name': 'SYFT_CHECK_FOR_APP_UPDATE', 'value': 'false'}
#: MS-GRYPE-01: Grype downloads its vulnerability database before every scan (v6, 218 MB compressed and 3.5 GiB unpacked
#: on 2026-12-11, `internal review evidence MS-GRYPE-01`), which does not fit the 2Gi `/tmp`. The
#: database goes into an emptyDir of its own, mounted in the Grype container only. The size limit is a code constant, not
#: a setting: nobody is expected to tune it per installation, and when the database grows the constant is raised with the
#: Grype version (scan-runner/README.md, "Bumping a scanner version"). The pod's ephemeral-storage limit
#: (`SCANNER_RESOURCE_DEFAULTS['Grype']`, 8Gi) is held above it by a test.
GRYPE_DB_SIZE_LIMIT = '6Gi'
GRYPE_DB_MOUNT = {'name': GRYPE_DB_VOLUME_NAME, 'mountPath': GRYPE_DB_PATH}
#: `GRYPE_DB_CACHE_DIR` puts the database in that emptyDir; `GRYPE_CHECK_FOR_APP_UPDATE=false` stops the request to
#: toolbox-data.anchore.io at the end of a run (like Syft's). The database age check stays on its default (120h).
GRYPE_ENV = ({'name': 'GRYPE_DB_CACHE_DIR', 'value': GRYPE_DB_PATH},
             {'name': 'GRYPE_CHECK_FOR_APP_UPDATE', 'value': 'false'})
#: An explicit, empty config file for the filesystem Trivy container in feed mode, with a login or without one: Trivy
#: reads `trivy.yaml` from its working directory, which is the cloned repository, and a repository must not choose
#: options (a registry, a server) for a run on the feed. An explicit `--config` that exists replaces the default
#: lookup; `/dev/null` is an empty YAML file (verified in Trivy 0.77.0 `pkg/commands/app.go` `initConfig`: v0.75.0 also
#: added `--config ""` to skip loading, and `/dev/null` continues to load as empty YAML). The working directory stays
#: the repository on purpose: a repository's `.trivyignore` is read from there and keeps working, whereas moving the
#: working directory needs `--ignorefile`, which Trivy still refuses ("ignore file not found", `pkg/flag/report_flags.go`)
#: when the repository has none.
TRIVY_EMPTY_CONFIG = '/dev/null'
#: MAL-01-F2: both Trivy runs list every package they examined (`Packages` on each target, vulnerable or not), which is
#: what feeds the per-test component inventory (`n_scan_component`; the Trivy parser keeps no list when a language target
#: lacks `Packages`). The findings are the same with or without it. The report grows by about 1.6 KB per package as
#: Trivy writes it (indented; measured on a real image report, 464 packages, 0.9 MB); an image also lists its
#: OS packages. `MANUAL_SCAN_REPORT_MAX_BYTES` (64 MB) therefore holds about 40,000 packages; a larger scan is refused
#: at the callback (413) rather than delivered without its inventory. The runner copies these arguments as they are (it
#: replaces only `--output` and the targets).
TRIVY_LIST_ALL_PKGS = '--list-all-pkgs'
#: RUNSCAN-07 (owner decision K5 a, 2026-12-10): directories a repository (filesystem) Trivy scan skips by default.
#: Production scan job 31 (a .NET repository) produced two High findings on NuGet packages in test projects
#: (`tests/.../*.Tests/packages.lock.json`): Semgrep already skips `tests/` and Trivy leaves out npm devDependencies,
#: but NuGet test projects are scanned unless skipped. Kept as a code constant rather than a setting; a saved Trivy
#: scan definition whose extra arguments carry `--skip-dirs` replaces these patterns (the `/workspace/.reports` skip
#: always stays). Never added to container image scans (`_trivy_image_argv`).
#:
#: Checked against Trivy 0.77.0 (pinned in `scan-runner/Dockerfile`): `--skip-dirs` is a `Flag[[]string]` flag
#: (`aquasecurity/trivy` `v0.77.0`, `pkg/flag/scan_flags.go` `SkipDirsFlag`), so repeated `--skip-dirs` flags
#: accumulate, and the filesystem walker (`pkg/fanal/walker/fs.go` `BuildSkipPaths`/`WalkDirFunc` ->
#: `pkg/fanal/utils/utils.go` `SkipPath`) evaluates them with `github.com/bmatcuk/doublestar/v4` globs including
#: `**` (Trivy docs: Skipping files and directories / `--skip-dirs` at trivy.dev). `scan-runner/runner.py` copies every
#: argument other than `--output` and the `/workspace/src...` target(s) unchanged (`_with_output_and_target`), so
#: multi-scope and build-deps passes keep them too.
TRIVY_DEFAULT_SKIP_DIRS = ('**/tests', '**/test', '**/*.Tests')


def feed_mode(job, settings=None):
    """Whether the job runs while the intel feed is on: the job's frozen `feed_mode`, else the live settings'. With no
    answer from either it is off, so a job built without settings (a unit test, an old snapshot) is what it always was."""
    return bool(_snapshot_value(job, settings, 'feed_mode', False))


def _trivy_database_flags(job, settings):
    """Where Trivy's databases come from: the offline volume, a mirror (both databases), or its own defaults. Every run
    also leaves out its version check and telemetry (`TRIVY_ALWAYS_FLAGS`); in feed mode it also leaves out its
    dependency lookups (`TRIVY_FEED_ONLY_FLAGS`). No flag is listed twice."""
    flags = ['--cache-dir', TRIVY_CACHE_DIR]
    if ms.parse_scanner_db_volume(_snapshot_value(job, settings, 'scanner_db_volume', '')):
        flags += ['--skip-db-update', '--skip-java-db-update', '--offline-scan']
    else:
        db_repository = str(_snapshot_value(job, settings, 'trivy_db_repository', '') or '').strip()
        if db_repository:
            flags += ['--db-repository', db_repository, '--java-db-repository', java_db_repository(db_repository)]
    flags += [flag for flag in TRIVY_ALWAYS_FLAGS if flag not in flags]
    if feed_mode(job, settings):
        flags += [flag for flag in TRIVY_FEED_ONLY_FLAGS if flag not in flags]
    return flags


def _definition_snapshot(job):
    return getattr(job, 'config_snapshot', None) or {}


def _definition_csv(value):
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [part.strip() for part in re.split(r'[,\n]+', str(value or '')) if part.strip()]


def _definition_extra_args(scanner, job):
    """SCANCFG-01 phase 2: a saved scan definition's extra arguments, appended after the builder's own flags and before
    the targets. Validated again here (`scan_definition_service.extra_args_argv`, K4's second point), so a definition
    stored before a rule tightened is refused at dispatch (`ScanDefinitionError`, the job fails); a protected flag can
    never reach the argument list. Only the definition's own scanner gets them; a job without a definition gets nothing."""
    snapshot = _definition_snapshot(job)
    tokens = snapshot.get('definition_extra_args')
    if not tokens or snapshot.get('definition_scanner') != scanner:
        return []
    from services import scan_definition_service as sds
    return sds.extra_args_argv(scanner, list(tokens))


def _trivy_definition_flags(job, *, filesystem):
    """SCANCFG-01 phase 2: the typed options of a Trivy / Trivy Image definition, from the snapshot keys
    `apply_definition` froze (absent keys: nothing, so a job without a definition is byte for byte what it was).
    `trivy_skip_dirs` (filesystem only): one `--skip-dirs=/workspace/src/<path>` per path, one token each so run-scanner
    never takes the path for a scan target; `trivy_severity`: `--severity A,B`; `trivy_ignore_unfixed`: `--ignore-unfixed`.
    Every value is checked again."""
    from services import scan_definition_service as sds
    snapshot = _definition_snapshot(job)
    flags = []
    if filesystem and snapshot.get('trivy_skip_dirs'):
        for path in ms.normalize_scope_paths(snapshot['trivy_skip_dirs']):
            flags.append(f'--skip-dirs={SOURCE_PATH}/{path}')
    severities = _definition_csv(snapshot.get('trivy_severity'))
    if severities:
        if any(level not in sds.TRIVY_SEVERITIES for level in severities):
            raise ms.ManualScanConflict(N_('The Trivy severity list of this scan is not one Trivy takes.'))
        flags += ['--severity', ','.join(dict.fromkeys(severities))]
    if snapshot.get('trivy_ignore_unfixed') is True:
        flags.append('--ignore-unfixed')
    return flags


def _has_skip_dirs_flag(tokens):
    """Whether an argv token list carries `--skip-dirs` (`--skip-dirs <pattern>` or `--skip-dirs=<pattern>`)."""
    return any(token == '--skip-dirs' or token.startswith('--skip-dirs=') for token in (tokens or ()))


def _trivy_argv(report_path, scope_paths, settings=None, job=None):
    targets = [f'{SOURCE_PATH}/{path}' for path in scope_paths] or [SOURCE_PATH]
    extra_args = _definition_extra_args('Trivy', job)
    argv = [
        'fs',
        '--format', 'json',
        '--output', report_path,
        '--scanners', TRIVY_SCANNERS,
        '--no-progress',
        TRIVY_LIST_ALL_PKGS,
        '--skip-dirs', REPORTS_PATH,
    ]
    # RUNSCAN-07: skip test directories by default on repository scans; a definition's own `--skip-dirs` extra
    # arguments replace these defaults, while REPORTS_PATH above always stays.
    if not _has_skip_dirs_flag(extra_args):
        for pattern in TRIVY_DEFAULT_SKIP_DIRS:
            argv += ['--skip-dirs', pattern]
    # Every filesystem Trivy run in feed mode, with a login or without one (organizer, 2026-10-10: a repository must not
    # choose a registry or a server for a run on the feed either); with the feed off the argument list is unchanged.
    # MS-PUBLIC-01 review (finding 3): and every run on a repository cloned without a token. Such a repository is
    # anybody's, and its `trivy.yaml` (`server:`, `cache.backend:`, `db.repository:`) would send the runner to an
    # address of its choice, past the address guard of the clone.
    if feed_mode(job, settings) or feed_registry_secret(job, settings) or ms.clone_is_anonymous(job):
        argv += ['--config', TRIVY_EMPTY_CONFIG]
    return (argv + _trivy_timeout_flags(job, settings) + _trivy_database_flags(job, settings)
            + _trivy_definition_flags(job, filesystem=True) + extra_args + targets)


def semgrep_excluded_rules(job, settings=None):
    """The rule ids a Semgrep task passes as `--exclude-rule`: the job's frozen `semgrep_exclude_rules`, else the live
    setting. Also what the import reads as excluded on purpose (SEMGREP-CLOSE-RULES-01)."""
    snapshot = getattr(job, 'config_snapshot', None) or getattr(job, 'scope_snapshot', None) or {}
    value = (snapshot.get('semgrep_exclude_rules') if 'semgrep_exclude_rules' in snapshot else
             _snapshot_value(job, settings, 'semgrep_exclude_rules', ''))
    return [rule_id.strip() for rule_id in re.split(r'[,\n]+', str(value or '')) if rule_id.strip()]


def _semgrep_argv(report_path, scope_paths, settings=None, job=None):
    snapshot = getattr(job, 'config_snapshot', None) or getattr(job, 'scope_snapshot', None) or {}
    ruleset_value = snapshot.get('semgrep_ruleset') or _snapshot_value(
        job, settings, 'semgrep_ruleset', ms.SEMGREP_BUNDLED_RULES_PATH)
    rulesets = [part.strip() for part in re.split(r'[,\n]+', str(ruleset_value))
                if part.strip()]
    # PROD-02-F2-4: the bundled open rules are the default for every installation; the Registry's packs only run once
    # an administrator turned them on.
    rulesets = list(dict.fromkeys(rulesets)) or [ms.SEMGREP_BUNDLED_RULES_PATH]
    exclude = snapshot.get('semgrep_exclude') if 'semgrep_exclude' in snapshot else _snapshot_value(
        job, settings, 'semgrep_exclude', '')
    rules_volume = (snapshot.get('semgrep_rules_volume') if 'semgrep_rules_volume' in snapshot else
                    _snapshot_value(job, settings, 'semgrep_rules_volume', ''))
    if rules_volume and not snapshot.get('semgrep_ruleset'):
        rulesets = [ms.SEMGREP_LOCAL_RULES_PATH]     # no frozen selection: the live settings' only choice
    if rules_volume:
        # AIR-04: local rules only; a registry pack frozen into the same job is refused, not fetched.
        ms.refuse_registry_rules_when_local(rulesets)
    elif settings is not None:
        # PROD-02-F2-4: the last stop before the argument list. With the switch off no Registry pack is passed, whatever
        # was frozen into the job (a settings object that does not say reads as off).
        ms.refuse_registry_rules_when_off(settings, rulesets)
    targets = [f'{SOURCE_PATH}/{path}' for path in scope_paths] or [SOURCE_PATH]
    argv = [
        'scan',
        '--sarif',
        '--output', report_path,
        '--no-git-ignore',
        '--disable-version-check',
    ]
    if rules_volume or not any(ms.is_registry_config(ruleset) for ruleset in rulesets):
        # No registry pack: nothing needs semgrep.dev, so nothing goes there (AIR-04; AIR-08's bundled-only run).
        argv += ['--metrics', 'off']
    for ruleset in rulesets:
        argv += ['--config', ruleset]
    if exclude:
        for pat in exclude.split(','):
            pat = pat.strip()
            if pat:
                argv += ['--exclude', pat]
    for rule_id in semgrep_excluded_rules(job, settings):
        argv += ['--exclude-rule', rule_id]
    # SCANCFG-01 phase 2: a definition's `severity_min` (frozen as the level and every one above it), then its extra
    # arguments; a job without a definition has neither key and keeps its argument list.
    severities = _definition_csv(snapshot.get('semgrep_severity'))
    if severities:
        from services import scan_definition_service as sds
        if any(level not in sds.SEMGREP_SEVERITIES for level in severities):
            raise ms.ManualScanConflict(N_('The Semgrep severity list of this scan is not one Semgrep takes.'))
        for level in dict.fromkeys(severities):
            argv += ['--severity', level]
    return argv + _definition_extra_args('Semgrep', job) + targets


def _osv_argv(report_path, scope_paths, settings=None, job=None):
    argv = [
        '--format', 'json',
        '--output', report_path,
    ]
    if ms.parse_scanner_db_volume(_snapshot_value(job, settings, 'scanner_db_volume', '')):
        argv.append('--offline')     # AIR-06: the databases are mounted at OSV_DB_PATH (scanner_container's env)
    if scope_paths:
        for path in scope_paths:
            argv += ['-r', f'{SOURCE_PATH}/{path}']
    else:
        argv += ['-r', SOURCE_PATH]
    return argv


def _syft_argv(report_path, scope_paths, settings=None, job=None):
    if scope_paths and len(scope_paths) > 1:
        raise ms.ManualScanConflict(
            N_('Syft SBOM generator currently supports at most one directory scope per task, received %(scope_paths)r.'), scope_paths=scope_paths
        )
    target = f'{SOURCE_PATH}/{scope_paths[0]}' if scope_paths else SOURCE_PATH
    return [
        f'dir:{target}',
        '-o', f'cyclonedx-json={report_path}',
    ]


def _grype_argv(report_path, scope_paths, settings=None, job=None):
    """MS-GRYPE-01: `grype dir:<source>[/<scope>] --output json --file <report>` and one `--exclude` per entry of
    `TRIVY_DEFAULT_SKIP_DIRS` (Grype's `--exclude` takes the same `**/tests` globs; measured on v0.122.1). Nothing a person
    types reaches this list (`EXTRA_ARG_ALLOWLIST['Grype']` is empty), and `--fail-on` is never passed."""
    if scope_paths and len(scope_paths) > 1:
        raise ms.ManualScanConflict(
            N_('Grype currently supports at most one directory scope per task, received %(scope_paths)r.'), scope_paths=scope_paths
        )
    target = f'{SOURCE_PATH}/{scope_paths[0]}' if scope_paths else SOURCE_PATH
    argv = [f'dir:{target}', '--output', 'json', '--file', report_path]
    for pattern in TRIVY_DEFAULT_SKIP_DIRS:
        argv += ['--exclude', pattern]
    return argv


def depcheck_offline(job, settings=None):
    """INT-09 part 9: whether Dependency-Check runs from the volume's database and asks nobody: only while the intel
    feed is on (the job's frozen `feed_mode`, else the live settings'). With the feed off it runs as it always did,
    whatever the scanner database volume says (review F1: that volume is Trivy's and OSV-Scanner's). In feed mode
    without the volume the gate refuses the scan first; were it not refused, the offline argv would fail on an empty
    database rather than reach the internet."""
    return bool(_snapshot_value(job, settings, 'feed_mode', False))


def uses_scanner_db_volume(scanner, job, settings=None):
    """Whether this scanner's container mounts the job's scanner database volume: Trivy, Trivy Image and OSV-Scanner
    whenever it is set (AIR-06); Dependency-Check only offline, that is in feed mode."""
    if scanner == 'Dependency-Check':
        return depcheck_offline(job, settings)
    return scanner in DB_SCANNERS


def _depcheck_argv(report_path, scope_paths, settings=None, job=None):
    targets = [f'{SOURCE_PATH}/{path}' for path in scope_paths] or [SOURCE_PATH]
    argv = [
        '--format', 'JSON',
        '--out', report_path,
        '--data', DEPCHECK_DATA_PATH,
    ]
    if depcheck_offline(job, settings):
        # With the feed off nothing is added to the offline flags (the Job is what it always was); the build
        # sandbox's output is the one argument added below.
        argv += list(DEPCHECK_OFFLINE_FLAGS)
    for target in targets:
        argv += ['--scan', target]
    # Manual scan 07-2: the dependencies the build sandbox resolved, read-only from the `build` volume. The scanned
    # tree stays as it is: jars and lockfiles checked into the repository are still found there.
    return argv + ['--scan', BUILD_DEPS_PATH]


def _trivy_image_argv(report_path, scope_paths, settings=None, job=None):
    target = scope_paths[0] if scope_paths else ''
    if not target or not ms._SHA256_IMAGE_REF_RE.match(target):
        raise ms.ManualScanConflict(
            N_('Container image scanning requires an immutable digest reference (<image>@sha256:...), got %(target)r. Mutable tags are not permitted.'), target=target
        )
    argv = [
        'image',
        '--format', 'json',
        '--output', report_path,
        '--scanners', TRIVY_SCANNERS,
        '--no-progress',
        TRIVY_LIST_ALL_PKGS,
        # MS-07C review: the container's working directory is the cloned repository in a mixed scan, so Trivy would
        # read the repository's own trivy.yaml (`insecure: true` would switch TLS verification off for the registry
        # login, `server:` or `cache.backend` would send the private image's inventory elsewhere). Always an empty config.
        '--config', TRIVY_EMPTY_CONFIG,
    ]
    return (argv + _trivy_timeout_flags(job, settings) + _trivy_database_flags(job, settings)
            + _trivy_image_cache_flags(job) + _trivy_definition_flags(job, filesystem=False)
            + _definition_extra_args('Trivy Image', job) + [target])


#: RUNNER-01 part 4.4a finding F8: the scan cache backend of a Trivy Image container that mounts the scanner database
#: volume. Its two read-only `subPath` mounts (`TRIVY_CACHE_DIR/db`, `/java-db`) make the kubelet create
#: `TRIVY_CACHE_DIR` itself, owned by root (mode 2755 with the fsGroup), so the scan's uid 65532 cannot create Trivy's
#: layer cache (`fanal/`) there and every image scan ended `mkdir /tmp/trivy-cache/fanal: permission denied`. A
#: filesystem scan is not affected: `trivy fs` already defaults to `memory`, `trivy image` to `fs` (Trivy 0.77.0
#: `--help` of both). The memory backend keeps the per-layer analysis results of this one run in the process, which a
#: fresh pod's `fs` cache never reused anyway; the databases are still read from `--cache-dir`. Not a setting: it is the
#: only backend that works with this mount layout, and `--cache-backend` stays protected (`PROTECTED_FLAGS`).
TRIVY_IMAGE_VOLUME_CACHE_FLAGS = ('--cache-backend', 'memory')


def _trivy_image_cache_flags(job):
    """`--cache-backend memory` for a Trivy Image scan that mounts the scanner database volume (F8); nothing otherwise,
    so a Job without the volume is byte for byte what it was. The condition is the mounts' own (the job's frozen
    `scanner_db_volume`, `_scanner_db_plan_volume`), not the live setting: only the mounts make the directory root's."""
    if _scanner_db_plan_volume(job) is not None:
        return list(TRIVY_IMAGE_VOLUME_CACHE_FLAGS)
    return []


#: SCANCFG-01 phase 3: Gitleaks as a manual scan. The runner image carries the binary (`GITLEAKS_VERSION`, scan-runner/
#: Dockerfile) and the one clone this Job makes is `--depth 1`, so there is no history to read: the scan is
#: `gitleaks dir` over the checked-out tree (`gitleaks git` would read the one commit of each branch tip and report
#: other branches' files as new). The container's working directory is the checkout, so the target is a path relative to
#: it (`.` or the scope path) and a finding's `File` is repository-relative, as the CI template's `gitleaks git .` writes
#: it: the same secret has the same identity (`rule|file|line`) in a CI upload and in a manual scan.
#: The generated configuration is the runner's (`scan-runner/runner.py`, `gitleaks_config_toml`): the app only names the
#: path and the excluded directory and file names (run-scanner flags), which the runner checks again.
GITLEAKS_CONFIG_PATH = '/tmp/gitleaks-secops.toml'
#: The CI template's (`ci-cd-templates` `common/gitleaks.yml`) defaults: directory names matched at any depth below the
#: scan target, and file name globs (`*` is any run of characters inside one name).
GITLEAKS_DEFAULT_EXCLUDE_DIRS = ('docs', 'doc', 'tests', 'test', '__tests__', 'testdata', 'spec', 'fixtures', 'e2e',
                                 'mocks', '.compose', '.k8s')
GITLEAKS_DEFAULT_EXCLUDE_FILES = ('*_test.go', '*.test.*', '*.spec.*', 'test_*.py')
GITLEAKS_EXCLUDE_DIR_RE = re.compile(r'^[A-Za-z0-9._-]+$')
GITLEAKS_EXCLUDE_FILE_RE = re.compile(r'^[A-Za-z0-9._*-]+$')
GITLEAKS_EXCLUDE_MAX = 50
GITLEAKS_EXCLUDE_DIR_FLAG = '--gitleaks-exclude-dir'
GITLEAKS_EXCLUDE_FILE_FLAG = '--gitleaks-exclude-file'
#: SCANCFG-01 phase 2: run-scanner writes `useDefault = true` instead of extending the repository's `.gitleaks.toml`.
GITLEAKS_NO_REPO_CONFIG_FLAG = '--gitleaks-no-repo-config'


def gitleaks_excludes(job, settings=None):
    """(directory names, file name globs) this Job's Gitleaks scan leaves out. The job's frozen `gitleaks_exclude_paths` /
    `gitleaks_exclude_files` (a saved scan definition, phase 2: `apply_definition` writes the definition's
    `exclude_paths` / `exclude_files` there) else the live settings', else the CI template's defaults;
    an explicit empty list excludes nothing. Every item is checked here (the character set, at most 50 of each, a name
    that is not only dots, a glob with at least one letter or digit: `*` alone would leave every file out and read as a
    clean scan) and again by the runner."""
    result = []
    for key, default, pattern in (('gitleaks_exclude_paths', GITLEAKS_DEFAULT_EXCLUDE_DIRS, GITLEAKS_EXCLUDE_DIR_RE),
                                  ('gitleaks_exclude_files', GITLEAKS_DEFAULT_EXCLUDE_FILES, GITLEAKS_EXCLUDE_FILE_RE)):
        value = _snapshot_value(job, settings, key, None)
        items = default if value is None else value
        if isinstance(items, str) or not isinstance(items, (list, tuple)):
            raise ms.ManualScanConflict(N_('The Gitleaks exclusion list %(key)s is not a list.'), key=key)
        cleaned = list(dict.fromkeys(str(item).strip() for item in items if str(item).strip()))
        if len(cleaned) > GITLEAKS_EXCLUDE_MAX:
            raise ms.ManualScanConflict(N_('The Gitleaks exclusion list %(key)s has more than %(maximum)d entries.'),
                                        key=key, maximum=GITLEAKS_EXCLUDE_MAX)
        for item in cleaned:
            if not pattern.match(item) or item.strip('.') == '' or not re.search(r'[A-Za-z0-9]', item):
                raise ms.ManualScanConflict(
                    N_('A Gitleaks exclusion is not a plain directory name or file name pattern: %(item)r.'), item=item)
        result.append(tuple(cleaned))
    return result[0], result[1]


def _gitleaks_argv(report_path, scope_paths, settings=None, job=None):
    if scope_paths and len(scope_paths) > 1:
        raise ms.ManualScanConflict(
            N_('Gitleaks currently supports at most one directory scope per task, received %(scope_paths)r.'),
            scope_paths=scope_paths)
    gitleaks_excludes(job, settings)      # refuse a bad exclusion here too, before a Job exists
    return [
        'dir',
        '--no-banner',
        '--redact',
        '--report-format', 'json',
        '--report-path', report_path,
        '--exit-code', '0',
        '--config', GITLEAKS_CONFIG_PATH,
    ] + _definition_extra_args('Gitleaks', job) + [scope_paths[0] if scope_paths else '.']


def _gitleaks_runner_flags(job, settings=None):
    """run-scanner's flags for a Gitleaks task: the exclusions the runner writes into the generated configuration. `=` form,
    so a name that starts with `-` is never read as an option."""
    dirs, files = gitleaks_excludes(job, settings)
    # SCANCFG-01 phase 2: a definition with `honor_repo_config` false; absent or true keeps the flags as they were.
    no_repo_config = [GITLEAKS_NO_REPO_CONFIG_FLAG] if _definition_snapshot(job).get(
        'gitleaks_honor_repo_config') is False else []
    return ([f'{GITLEAKS_EXCLUDE_DIR_FLAG}={name}' for name in dirs]
            + [f'{GITLEAKS_EXCLUDE_FILE_FLAG}={name}' for name in files] + no_repo_config)


# ---------------------------------------------------------------------------
# ZAP (DAST-20-B; plan internal plan DAST-20, section 2)
# ---------------------------------------------------------------------------
#: A DAST job (`manual_scan_job.kind` 'dast') runs one ZAP task against the saved (or overridden) web address. ZAP runs
#: in its own container from its own image (`zap_image`: MANUAL_SCAN_IMAGE__ZAP pinned by digest, Settings, Runner),
#: not from the runner image; the runner's standard-library `runner.py` and `run-scanner` reach it through the
#: `runner-tools` emptyDir an init container fills from the runner image. There is no checkout and no clone Secret.
#: ZAP_SCANNER, the container and volume names, the login and API document mounts and ZAP_ALLOWED_MOUNTS are in
#: `k8s_job_render` (the Kubernetes half, RUNNER-01 4.1).
#: zap-baseline.py works in /zap/wrk (reports, its plan, the hook, the visited list); ZAP keeps its session and add-on
#: state under $HOME/.ZAP. Both are emptyDirs: the root filesystem stays read-only.
ZAP_WORK_PATH = '/zap/wrk'
ZAP_HOME_PATH = '/home/zap'
#: The ZAP image's own user (`zap`, uid 1000). The pod's other containers stay on 65532; the emptyDirs are world-writable.
ZAP_USER = 1000
ZAP_REPORT_NAME = 'zap-report.xml'
ZAP_HTML_NAME = 'zap-report.html'
ZAP_HOOK_PATH = f'{ZAP_WORK_PATH}/secops-zap-hook.py'
#: The script per mode (plan 2.2): passive is the baseline, active the full scan (behind the definition's confirmation
#: and the host row's `active_allowed`, never chosen at run time).
ZAP_SCRIPTS = {'passive': 'zap-baseline.py', 'active': 'zap-full-scan.py'}
#: `-T` is the spider minutes plus this constant (plan 1.1: "passive_wait_minutes is not an option").
ZAP_PASSIVE_WAIT_EXTRA_MINUTES = 10
#: run-scanner's ZAP flags: where to put the HTML report and the visited-URL list it copies out of /zap/wrk.
ZAP_RUNNER_HTML_FLAG = '--zap-html'
ZAP_RUNNER_VISITS_FLAG = '--zap-visited'
#: The report kinds of a ZAP task (manual_scan_service.REPORT_KINDS_BY_SCANNER): the XML report the parser reads, then
#: two artifact-only kinds the uploader sends first.
ZAP_HTML_KIND = 'zap_html'
ZAP_VISITS_KIND = 'zap_visited_urls'
#: Where the init container writes the copy (its own mount of the emptyDir) and what it copies: the two files the ZAP
#: container runs. Nothing else of the runner image (rules, vendored code, binaries) reaches the ZAP container.
RUNNER_TOOLS_COPY_PATH = '/runner-tools'
RUNNER_TOOLS_FILES = ('runner.py', 'run-scanner')
#: DAST-20-D: the attempt's scan login Secret (`dast_login_secret_name`), mounted read-only into `scanner-zap` only, at
#: DAST_LOGIN_PATH (one file per key of `dast_login_service.SECRET_KEYS`). run-scanner reads the files; the token it gets
#: never reaches an argument, a variable, the manifest or the log. These are run-scanner's flags for it.
ZAP_RUNNER_LOGIN_FLAG = '--zap-login-dir'
ZAP_RUNNER_AUTH_CHECK_FLAG = '--zap-auth-check'
#: DAST-20-E: an API scan (`zap-api-scan.py -f openapi`). `-T` is this constant (ZAP's start and the passive scan's
#: wait; there is no spider). A repository document is the attempt's ConfigMap (`dast_spec_config_map_name`), mounted
#: read-only into `scanner-zap` only, at DAST_SPEC_PATH; run-scanner copies the document it scanned to the task's
#: `zap_api_spec` report path, and without `--zap-api-writes` hands ZAP a copy with the operations beyond GET removed.
ZAP_API_SCRIPT = 'zap-api-scan.py'
ZAP_API_WAIT_MINUTES = 15
ZAP_API_SPEC_KIND = 'zap_api_spec'
ZAP_RUNNER_API_SPEC_FLAG = '--zap-api-spec'
ZAP_RUNNER_API_WRITES_FLAG = '--zap-api-writes'
#: DAST-20-E: `zap-api-scan.py` loads two scripts from /home/zap/.ZAP_D and runs the active scan with the policy
#: `API-Minimal` from /home/zap/.ZAP/policies, both shipped in the image's home, which the `zap-home` emptyDir hides. An
#: API scan's Job therefore copies them into the emptyDir first: an init container of the ZAP image, as ZAP's own user,
#: with only `zap-home` mounted (at ZAP_HOME_SEED_PATH). A web scan's Job is unchanged.
ZAP_HOME_SEED_SOURCES = (f'{ZAP_HOME_PATH}/.ZAP', f'{ZAP_HOME_PATH}/.ZAP_D')


def dast_api_plan(job, attempt=None):
    """DAST-20-E: what the Job of a DAST API scan carries, from the frozen snapshot only: `{'source', 'document',
    'config_map', 'key', 'writes'}` (`document` is what `-t` names: the address on the target, or the ConfigMap's file),
    or None for a web scan. A snapshot whose document address is off the target's origin, or whose repository document
    has no known format, is refused before a Job exists."""
    from services import dast_api_spec
    snapshot = getattr(job, 'config_snapshot', None) or {}
    source = snapshot.get('zap_api_source')
    if source in (None, '', dast_api_spec.SOURCE_NONE):
        return None
    writes = bool(snapshot.get('dast_active_allowed'))
    if source == dast_api_spec.SOURCE_URL:
        url = snapshot.get('zap_api_spec_url') or ''
        target = _zap_snapshot_target(job)
        if not dast_api_spec.origin_of(url) or dast_api_spec.origin_of(url) != dast_api_spec.origin_of(target):
            raise ms.ManualScanConflict(N_('This DAST scan has an API document address outside its target in its frozen '
                                           'settings.'))
        return {'source': source, 'document': url, 'config_map': None, 'key': None, 'writes': writes}
    if source == dast_api_spec.SOURCE_REPOSITORY:
        key = dast_api_spec.CONFIG_MAP_KEYS.get(snapshot.get('zap_api_spec_format'))
        if key is None:
            raise ms.ManualScanConflict(N_('This DAST scan has an API document of an unknown format in its frozen '
                                           'settings.'))
        attempt = job.attempt if attempt is None else int(attempt)
        return {'source': source, 'document': f'{DAST_SPEC_PATH}/{key}',
                'config_map': dast_spec_config_map_name(job.id, attempt), 'key': key, 'writes': writes}
    raise ms.ManualScanConflict(N_('This DAST scan has an unknown API document source in its frozen settings.'))


def dast_login_plan(job, attempt=None):
    """DAST-20-D: what the Job of a DAST scan with a login carries, from the frozen snapshot only (so the manifest stays
    pure and an adopted Job is the same): `{'secret_name', 'check_url'}`, or None for a scan without a login. The check
    address must be on the target's own origin (it carries the token); a snapshot that says otherwise is refused."""
    snapshot = getattr(job, 'config_snapshot', None) or {}
    frozen = snapshot.get('dast_login')
    if not frozen:
        return None
    if not isinstance(frozen, dict) or not isinstance(frozen.get('id'), int) or frozen.get('host') != getattr(
            job, 'target_host', None):
        raise ms.ManualScanConflict(N_('This DAST scan has an unusable scan login in its frozen settings.'))
    check = snapshot.get('zap_auth_check_url') or None
    if check is not None:
        from services.scan_definition_service import same_origin
        if not same_origin(_zap_snapshot_target(job), check):
            raise ms.ManualScanConflict(N_('This DAST scan has a check address outside its target in its frozen '
                                           'settings.'))
    attempt = job.attempt if attempt is None else int(attempt)
    return {'secret_name': dast_login_secret_name(job.id, attempt), 'check_url': check}


def is_dast_job(job) -> bool:
    return getattr(job, 'kind', None) == 'dast'


def zap_image(settings=None):
    """The pinned ZAP image (`<image>@sha256:<64 hex>`) from MANUAL_SCAN_IMAGE__ZAP (an inline digest, or the image and
    MANUAL_SCAN_IMAGE_DIGEST__ZAP), or `ManualScanConflict` with the setting's name. Both are Settings, Runner values
    (ZAP-IMAGE-UI-01, 0.9.2.1): the database row first, the environment as the fallback (`SettingsService.get`), read
    on every call, so a saved value counts at once. Without them a ZAP definition is saved but not run (DAST-20-A's
    gate)."""
    settings = settings or ms.get_settings()
    image_for = getattr(settings, 'image_for', None)
    digest_for = getattr(settings, 'image_digest_for', None)
    image = str(image_for(ZAP_SCANNER) if image_for else '').strip()
    if not image:
        raise ms.ManualScanConflict(N_('No ZAP image is configured: set the ZAP image (MANUAL_SCAN_IMAGE__ZAP) under '
                                       'Settings, Runner, pinned with an immutable @sha256 digest.'))
    if re.search(r'@sha256:[0-9a-fA-F]{64}$', image):
        return image
    digest = str(digest_for(ZAP_SCANNER) if digest_for else '').strip()
    if not _SHA256_DIGEST_RE.fullmatch(digest):
        raise ms.ManualScanConflict(N_('The ZAP image must be pinned with an immutable @sha256 digest: end the ZAP '
                                       'image (MANUAL_SCAN_IMAGE__ZAP) with @sha256:... or give its digest under '
                                       'Settings, Runner.'))
    return image_ref(image, digest)


def _zap_snapshot_target(job):
    """The effective target the job froze (`dast_target_url`), checked again: a snapshot that does not hold a usable
    address is refused here, before a Job exists."""
    from services import dast_target
    raw = _definition_snapshot(job).get('dast_target_url')
    try:
        return dast_target.parse_target(raw).url
    except dast_target.TargetRefused:
        raise ms.ManualScanConflict(N_('This DAST scan has no usable web address in its frozen settings.')) from None


def _zap_argv(report_path, scope_paths, settings=None, job=None):
    """`zap-baseline.py` (passive) or `zap-full-scan.py` (active) with DAST-13's flags, from the job's snapshot only:
    `-t <target> -m <spider> -T <spider+10> -I -x zap-report.xml -r zap-report.html --hook=<hook>`. The report names are
    relative to /zap/wrk (run-scanner copies them to the report paths). Nothing a person typed reaches the argv but the
    validated address: the definition's extra-argument list for ZAP is empty and checked again here."""
    if scope_paths:
        raise ms.ManualScanConflict(N_('A DAST scan has no repository scope.'))
    snapshot = _definition_snapshot(job)
    mode = snapshot.get('zap_mode') or 'passive'
    if mode not in ZAP_SCRIPTS:
        raise ms.ManualScanConflict(N_('This DAST scan has an unknown mode in its frozen settings.'))
    if mode == 'active' and not snapshot.get('dast_active_allowed'):
        # Frozen at enqueue only when the definition's confirmation and the host row's permission both held.
        raise ms.ManualScanConflict(N_('This DAST scan asks for active mode without its confirmation.'))
    raw = snapshot.get('zap_spider_minutes')
    try:
        minutes = 5 if raw is None else int(raw)       # the catalogue's default; 0 is a value, and refused below
    except (TypeError, ValueError):
        minutes = 0
    if not 1 <= minutes <= 30:
        raise ms.ManualScanConflict(N_('This DAST scan has spider minutes outside 1 to 30 in its frozen settings.'))
    api = dast_api_plan(job)
    if api is not None:
        # DAST-20-E: `zap-api-scan.py` imports the document and requests its operations; `-O` sends every request to
        # the target's origin whatever the document's servers say; passive mode adds `-S` (safe mode: no active scan).
        from services import dast_api_spec
        return [
            ZAP_API_SCRIPT,
            '-t', api['document'],
            '-f', 'openapi',
            '-O', dast_api_spec.origin_of(_zap_snapshot_target(job)),
        ] + (['-S'] if mode == 'passive' else []) + [
            '-T', str(ZAP_API_WAIT_MINUTES),
            '-I',
            '-x', ZAP_REPORT_NAME,
            '-r', ZAP_HTML_NAME,
            f'--hook={ZAP_HOOK_PATH}',
        ] + _definition_extra_args(ZAP_SCANNER, job)
    return [
        ZAP_SCRIPTS[mode],
        '-t', _zap_snapshot_target(job),
        '-m', str(minutes),
        '-T', str(minutes + ZAP_PASSIVE_WAIT_EXTRA_MINUTES),
        '-I',
        '-x', ZAP_REPORT_NAME,
        '-r', ZAP_HTML_NAME,
        f'--hook={ZAP_HOOK_PATH}',
    ] + _definition_extra_args(ZAP_SCANNER, job)


def _zap_runner_flags(task):
    """run-scanner's ZAP flags: the report paths of the task's two artifact-only kinds."""
    return [f'{ZAP_RUNNER_HTML_FLAG}={report_path_for(task, ZAP_HTML_KIND)}',
            f'{ZAP_RUNNER_VISITS_FLAG}={report_path_for(task, ZAP_VISITS_KIND)}']


def _plan_mounts(mounts):
    """RUNNER-01 4.1: Kubernetes-shaped mounts (the constants above and below) as the plan's mounts, key for key."""
    return [render.mount_to_plan(mount) for mount in mounts]


def runner_tools_step():
    """RUNNER-01 4.1: the `runner-tools` step: copy `runner.py` and `run-scanner` from the runner image into the
    `runner-tools` emptyDir (plan 2.1)."""
    return {
        'name': RUNNER_TOOLS_CONTAINER,
        'command': render.COMMAND_RUNNER_TOOLS,
        'image': render.IMAGE_RUNNER,
        'args': [f'{RUNNER_DIR}/{name}' for name in RUNNER_TOOLS_FILES] + [RUNNER_TOOLS_COPY_PATH + '/'],
        'mounts': _plan_mounts([{'name': RUNNER_TOOLS_VOLUME, 'mountPath': RUNNER_TOOLS_COPY_PATH}]),
    }


def runner_tools_container(*, image):
    """The init container that copies `runner.py` and `run-scanner` from the runner image into the `runner-tools`
    emptyDir (plan 2.1). The runner image's own user, the hardened context, small limits; no credential, no network."""
    return render.render_container(runner_tools_step(), images={render.IMAGE_RUNNER: image})


def zap_home_seed_step():
    """RUNNER-01 4.1: the `zap-home-seed` step of an API scan (DAST-20-E), in the ZAP image as ZAP's user."""
    return {
        'name': ZAP_HOME_SEED_CONTAINER,
        'command': render.COMMAND_ZAP_HOME_SEED,
        'image': render.IMAGE_ZAP,
        'user': ZAP_USER,
        'args': ['-R', *ZAP_HOME_SEED_SOURCES, ZAP_HOME_SEED_PATH + '/'],
        'mounts': _plan_mounts([{'name': ZAP_HOME_VOLUME, 'mountPath': ZAP_HOME_SEED_PATH}]),
    }


def zap_home_seed_container(*, image):
    """DAST-20-E: the init container of an API scan that copies the ZAP image's own `.ZAP` (scan policies) and `.ZAP_D`
    (the scripts zap-api-scan.py loads) into the `zap-home` emptyDir before `scanner-zap` mounts it as $HOME. The ZAP
    image, ZAP's user, the restricted context, small limits; no credential, no other volume."""
    return render.render_container(zap_home_seed_step(), images={render.IMAGE_ZAP: image})


def zap_step(task, job, *, settings=None, login=None, api=None):
    """RUNNER-01 4.1: the ZAP task as a step (`zap_container` without the image, the context and the resources)."""
    report_kinds = list(task.expected_report_kinds or [])
    if not report_kinds:
        raise ms.ManualScanConflict(
            N_('Task %(task_id)s (%(task_scanner)s) declares no expected report kind.'), task_id=task.id,
            task_scanner=task.scanner)
    report_kind = report_kinds[0]
    report_path = report_path_for(task, report_kind)
    argv = scanner_argv(task.scanner, report_path=report_path, scope_paths=list(task.scope_paths or []),
                        settings=settings, job=job)
    # DAST-20-D: with a login (`dast_login_plan`), the directory of its Secret and the check address; the secret and the
    # token are never arguments. Without one the container is byte for byte part B's.
    login_flags, login_mounts = [], []
    if login is not None:
        login_flags.append(f'{ZAP_RUNNER_LOGIN_FLAG}={DAST_LOGIN_PATH}')
        if login.get('check_url'):
            login_flags.append(f"{ZAP_RUNNER_AUTH_CHECK_FLAG}={login['check_url']}")
        login_mounts.append(dict(DAST_LOGIN_MOUNT))
    # DAST-20-E: an API scan (`dast_api_plan`): where the scanned document goes, the permission for operations beyond
    # GET, and the ConfigMap of a repository document. Without one the container is part B's (or D's).
    if api is not None:
        login_flags.append(f'{ZAP_RUNNER_API_SPEC_FLAG}={report_path_for(task, ZAP_API_SPEC_KIND)}')
        if api.get('writes'):
            login_flags.append(ZAP_RUNNER_API_WRITES_FLAG)
        if api.get('config_map'):
            login_mounts.append(dict(DAST_SPEC_MOUNT))
    return {
        'name': SCANNER_CONTAINER_NAMES[ZAP_SCANNER],
        'command': render.COMMAND_RUN_SCANNER,
        'image': render.IMAGE_ZAP,
        'user': ZAP_USER,
        'args': [
            '--scanner', task.scanner,
            '--report-kind', report_kind,
            '--report', report_path,
            '--exit-file', exit_code_path_for(task, report_kind),
            '--meta-file', meta_path_for(task),
            '--attempt', str(job.attempt),
        ] + _zap_runner_flags(task) + login_flags + ['--'] + argv,
        'working_dir': ZAP_WORK_PATH,
        'mounts': _plan_mounts([
            {'name': RUNNER_TOOLS_VOLUME, 'mountPath': RUNNER_DIR, 'readOnly': True},
            {'name': ZAP_WORK_VOLUME, 'mountPath': ZAP_WORK_PATH},
            {'name': ZAP_HOME_VOLUME, 'mountPath': ZAP_HOME_PATH},
            dict(TMP_MOUNT),
            dict(WORKSPACE_MOUNT),
        ] + login_mounts),
        'env': [{'name': 'HOME', 'value': ZAP_HOME_PATH}, {'name': 'IS_CONTAINERIZED', 'value': 'true'}],
    }


def zap_container(task, job, *, image, settings=None, login=None, api=None):
    """The ZAP task as an init container (before the uploader, like every scanner): the ZAP image, `run-scanner` from
    the read-only `runner-tools` copy run by the image's Python, the user `zap` (uid 1000) with the restricted context,
    `/zap/wrk`, `$HOME` and `/tmp` as emptyDirs, the shared workspace for the reports the uploader sends. No Secret is
    mounted and no variable names one; `IS_CONTAINERIZED` makes zap-baseline.py start ZAP in place rather than through
    `docker run` (zap_common.running_in_docker reads it)."""
    step = zap_step(task, job, settings=settings, login=login, api=api)
    return render.render_container(step, images={render.IMAGE_ZAP: image},
                                   resources=_scanner_resources(task.scanner, settings=settings))


SCANNER_ARGV_BUILDERS = {
    'Trivy': _trivy_argv,
    'Semgrep': _semgrep_argv,
    'OSV-Scanner': _osv_argv,
    'Syft': _syft_argv,
    'Dependency-Check': _depcheck_argv,
    'Trivy Image': _trivy_image_argv,
    'Gitleaks': _gitleaks_argv,
    'Grype': _grype_argv,
    # DAST-20-B: runs only in a DAST job (`kind` 'dast'), from its own image; never offered as a repository scanner.
    'ZAP': _zap_argv,
}

#: DAST-20-B: the scanners that scan a web address, not a repository (a DAST job, from a saved definition only).
DAST_SCANNERS = ('ZAP',)


def scanner_is_supported(scanner) -> bool:
    return scanner in SCANNER_ARGV_BUILDERS


def scanner_argv(scanner, *, report_path, scope_paths, settings=None, job=None):
    """The scanner's argv, built from validated values only.

    A scanner with no adapter is refused rather than run with an empty command:
    an adapter that does not exist yet must not be able to produce a report
    that looks like a clean scan.
    """
    builder = SCANNER_ARGV_BUILDERS.get(scanner)
    if builder is None:
        raise ms.ManualScanConflict(
            N_('Scanner %(scanner)r has no runner adapter in this deployment; its scanning profile has not been delivered.'), scanner=scanner)
    return list(builder(
        report_path, list(scope_paths or []), settings=settings, job=job))


def _slug(value):
    return ''.join(ch if ch.isalnum() else '-' for ch in str(value).lower()).strip('-')


def report_path_for(task, report_kind):
    return f'{REPORTS_PATH}/{_slug(task.scanner)}--{_slug(report_kind)}.json'


def exit_code_path_for(task, report_kind):
    return f'{REPORTS_PATH}/{_slug(task.scanner)}--{_slug(report_kind)}.exit-code'


def meta_path_for(task):
    return f'{REPORTS_PATH}/{_slug(task.scanner)}--task.json'


def image_ref(image, digest):
    """Use the digest when the deployment pinned one, the tag otherwise."""
    if digest:
        base = (image or '').split('@', 1)[0]
        # Strip a tag only when the final colon is after the final slash. This
        # preserves registries with ports (registry.example:5000/team/image).
        slash = base.rfind('/')
        colon = base.rfind(':')
        if colon > slash:
            base = base[:colon]
        return f'{base}@{digest}'
    return image


WORKSPACE_MOUNT = {'name': 'workspace', 'mountPath': WORKSPACE_PATH}
TMP_MOUNT = {'name': 'tmp', 'mountPath': '/tmp'}
SEMGREP_RULES_MOUNT = {'name': SEMGREP_RULES_VOLUME_NAME, 'mountPath': ms.SEMGREP_LOCAL_RULES_PATH, 'readOnly': True}


def _scanner_db_plan_volume(job):
    """RUNNER-01 4.1: the job's frozen offline scanner databases (AIR-06) as the plan names them (a provided read-only
    claim), or None when they are downloaded."""
    name = ms.parse_scanner_db_volume((getattr(job, 'config_snapshot', None) or {}).get('scanner_db_volume'))
    if name is None:
        return None
    return {'name': SCANNER_DB_VOLUME_NAME, 'type': render.VOLUME_PROVIDED,
            'source': {'kind': render.SOURCE_PVC, 'name': name}, 'read_only': True}


def _scanner_db_volume(job):
    """The pod volume for the job's frozen offline scanner databases (AIR-06), or None when they are downloaded."""
    volume = _scanner_db_plan_volume(job)
    return None if volume is None else render.render_volume(volume, {})


def _semgrep_rules_plan_volume(job):
    """RUNNER-01 4.1: the job's frozen local Semgrep rules (AIR-04) as the plan names them (a provided ConfigMap, mode
    0444, or a provided read-only claim), or None in registry mode."""
    ref = ms.parse_semgrep_rules_volume((getattr(job, 'config_snapshot', None) or {}).get('semgrep_rules_volume'))
    if ref is None:
        return None
    kind, name = ref
    if kind == 'configmap':
        return {'name': SEMGREP_RULES_VOLUME_NAME, 'type': render.VOLUME_PROVIDED,
                'source': {'kind': render.SOURCE_CONFIGMAP, 'name': name}, 'mode': 0o444}
    return {'name': SEMGREP_RULES_VOLUME_NAME, 'type': render.VOLUME_PROVIDED,
            'source': {'kind': render.SOURCE_PVC, 'name': name}, 'read_only': True}


def _semgrep_rules_volume(job):
    """The pod volume for the job's frozen local Semgrep rules (AIR-04), or None in registry mode."""
    volume = _semgrep_rules_plan_volume(job)
    return None if volume is None else render.render_volume(volume, {})


def _scanner_resources(scanner, settings=None):
    """Requests and limits for one scanner container.

    Bounded on purpose: an unbounded scanner is a denial-of-service against the
    node it lands on, and a node-level eviction takes the whole runner with it.
    The values are generous, not tuned -- tuning belongs to the deployment.
    """
    from services.setting_registry import (BUILD_SANDBOX_RESOURCE_ROW, RESOURCE_FIELDS, SCANNER_RESOURCE_DEFAULTS,
                                           resource_key)
    settings = settings or ms.get_settings()
    if scanner == BUILD_SANDBOX_RESOURCE_ROW:
        # Manual scan 07-2: the build sandbox's row has its own key name and defaults (setting_registry).
        def own(name):
            key = resource_key(scanner, name)
            return str(settings._get(key, _registry_default(key)))
        return {
            'requests': {'cpu': own('CPU_REQUEST'), 'memory': own('MEMORY_REQUEST'),
                         'ephemeral-storage': own('STORAGE_REQUEST')},
            'limits': {'cpu': own('CPU_LIMIT'), 'memory': own('MEMORY_LIMIT'),
                       'ephemeral-storage': own('STORAGE_LIMIT')},
        }
    prefix = f'MANUAL_SCAN_RESOURCES__{scanner.upper()}__'
    prefix_alt = f"MANUAL_SCAN_RESOURCES__{scanner.upper().replace('-', '_')}__"
    default = {name: value for name, _kind, value, _max in RESOURCE_FIELDS}   # SET-02 registry
    default.update(SCANNER_RESOURCE_DEFAULTS.get(scanner) or {})               # DAST-20-B: ZAP's own defaults

    def read(name):
        return str(settings._get(prefix + name, settings._get(prefix_alt + name, default[name])))
    return {
        'requests': {'cpu': read('CPU_REQUEST'), 'memory': read('MEMORY_REQUEST'),
                     'ephemeral-storage': read('STORAGE_REQUEST')},
        'limits': {'cpu': read('CPU_LIMIT'), 'memory': read('MEMORY_LIMIT'),
                   'ephemeral-storage': read('STORAGE_LIMIT')},
    }


#: The entry points the runner image must provide (RUNNER_CHECKOUT_COMMAND, RUNNER_RUN_SCANNER_COMMAND,
#: RUNNER_UPLOADER_COMMAND) are in `k8s_job_render`.
#: Used when the deployment has not pinned an agent image. The UI accepts one
#: immutable image reference (`repository@sha256:...`). The legacy separate
#: digest setting remains supported for existing deployments during migration.
DEFAULT_AGENT_IMAGE = _registry_default('MANUAL_SCAN_AGENT_IMAGE')
_SHA256_DIGEST_RE = re.compile(r'^sha256:[0-9a-fA-F]{64}$')


def agent_image(settings=None):
    settings = settings or ms.get_settings()
    image = str(settings._get('MANUAL_SCAN_AGENT_IMAGE', DEFAULT_AGENT_IMAGE)).strip()
    inline = re.search(r'@(?P<digest>sha256:[0-9a-fA-F]{64})$', image)
    if inline:
        return image
    digest = str(settings._get('MANUAL_SCAN_AGENT_IMAGE_DIGEST', '')).strip()
    if not _SHA256_DIGEST_RE.fullmatch(digest):
        raise ms.ManualScanConflict(
            N_('Runner image must be pinned with an immutable @sha256 digest.'))
    return image_ref(image, digest)


#: The clone Secret's keys: the token, and the connection's own CA bundle when it has one (INTG-03 D). The Secret
#: is mounted as a directory, so each key is a file next to the other.
CLONE_TOKEN_KEY = 'token'
CLONE_CA_KEY = 'ca.pem'
#: The clone user name the runner uses when `--username` is not given (GitLab's). The flag is sent only for another
#: name, so a GitLab manifest is what it was and a runner image without `--username` keeps working (INTG-03 D9).
DEFAULT_CLONE_USERNAME = 'oauth2'
#: The clone auth schemes (`ScmProvider.clone_auth_scheme`, INTG-07 part C). `--auth-scheme bearer` is sent only for
#: bearer, so a basic Job's arguments are the ones they were and an image without the flag keeps running GitLab,
#: GitHub and PAT scans (INTG-03 D9's rule); a bearer Job needs a runner image whose `checkout` knows the flag.
CLONE_AUTH_BASIC = 'basic'
CLONE_AUTH_BEARER = 'bearer'
#: MS-PUBLIC-01 review (finding 2): the checkout argument of a job cloned without a token, and of no other job. The
#: runner's `checkout` clones without a credential only when it is given; an image whose `checkout` does not know the
#: flag ends the step with an argument error before git runs (the job then goes to dead letter as a failed tokenless
#: clone), so a tokenless job needs a runner image that knows it.
CLONE_ANONYMOUS_FLAG = '--anonymous'
#: The proxy variables copied from the application pod to the checkout container, both spellings (curl reads
#: `http_proxy` only in lower case). Not copied when the address carries a login: a Pod spec is not a Secret.
PROXY_VARIABLES = ('HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'NO_PROXY', 'no_proxy')
_NO_PROXY_VARIABLES = ('NO_PROXY', 'no_proxy')


def proxy_environment(environ=None):
    """The checkout container's proxy variables: those of `environ` (the application pod's environment) that are set,
    as Kubernetes `env` entries, in `PROXY_VARIABLES` order. A proxy address with a user name or password in it is
    left out and a warning names the variable (never its value): the Job spec is readable by whoever can read Jobs,
    and a credential belongs in a Secret."""
    environ = os.environ if environ is None else environ
    entries = []
    for name in PROXY_VARIABLES:
        value = str(environ.get(name) or '').strip()
        if not value:
            continue
        if name not in _NO_PROXY_VARIABLES and _has_login(value):
            logger.warning('Manual scan: %s is not copied to the scan runner: the proxy address carries a login.', name)
            continue
        entries.append({'name': name, 'value': value})
    return entries


def _has_login(address):
    """Whether a proxy address names a user or password (`http://user:pass@proxy:3128`, also without a scheme)."""
    from services.outbound_registry import mask_credentials
    if mask_credentials(address) != address:
        return True
    authority = address.split('//', 1)[-1].split('/', 1)[0]
    return '@' in authority


def clone_secret_data(token, *, ca_pem=None):
    """The clone Secret's data: the token (none for an anonymous clone) and the connection's CA bundle."""
    data = {CLONE_TOKEN_KEY: token} if token else {}
    if ca_pem:
        data[CLONE_CA_KEY] = ca_pem.strip() + '\n'
    return data


def checkout_step(job, *, scm_uri, ref, commit_sha, clone_username=None, clone_ca=False, clone_auth_scheme=None):
    """Clones the repository at the job's frozen SHA (RUNNER-01 4.1: the step; `checkout_container` renders it).

    The clone credential is mounted here and nowhere else. The container is
    told the exact commit it must end up on: a checkout that lands on a moving
    ref instead would report findings for a revision the job never recorded.

    INTG-03 D: `--username` only when the connection's clone user name is not
    `oauth2` (GitHub's `x-access-token`); `clone_ca` points git at the
    connection's CA bundle, the clone Secret's `ca.pem` (`GIT_SSL_CAINFO`); the
    application pod's proxy variables (`proxy_environment`) are the cluster's,
    added after these when the step is rendered (`cluster['proxy_env']`).
    Plain values only: a credential stays a mounted file.

    INTG-07 part C: `clone_auth_scheme='bearer'` (an Entra access token) adds
    `--auth-scheme bearer` and no `--username` (a bearer header has no user);
    None and `basic` add nothing, so those arguments are byte for byte what
    they were. Any other scheme is refused.

    MS-PUBLIC-01: a job that froze a tokenless clone (`ms.clone_is_anonymous`)
    gets `--anonymous` (`CLONE_ANONYMOUS_FLAG`) and neither of the two above;
    every other job's arguments are unchanged.
    """
    scheme = clone_auth_scheme or CLONE_AUTH_BASIC
    if scheme not in (CLONE_AUTH_BASIC, CLONE_AUTH_BEARER):
        raise ms.ManualScanConflict(N_('The clone auth scheme %(scheme)r is not one the runner knows.'),
                                    scheme=str(scheme))
    args = [
        '--uri', scm_uri,
        '--ref', ref,
        '--commit', commit_sha,
        '--destination', SOURCE_PATH,
        '--credential-file', f'{CLONE_SECRET_MOUNT_PATH}/{CLONE_TOKEN_KEY}',
        '--depth', '1',
    ]
    if ms.clone_is_anonymous(job):
        # MS-PUBLIC-01 review (finding 2): the runner clones without a credential only when it is told to by name, so
        # an image older than the flag refuses the step (an unknown argument) instead of cloning without the
        # protections of its tokenless branch. Never a user name or a scheme next to it.
        args.append(CLONE_ANONYMOUS_FLAG)
    elif scheme == CLONE_AUTH_BEARER:
        args += ['--auth-scheme', CLONE_AUTH_BEARER]
    elif clone_username and clone_username != DEFAULT_CLONE_USERNAME:
        args += ['--username', clone_username]
    env = [{'name': 'HOME', 'value': '/tmp'}]
    if clone_ca:
        env.append({'name': 'GIT_SSL_CAINFO', 'value': f'{CLONE_SECRET_MOUNT_PATH}/{CLONE_CA_KEY}'})
    return {
        'name': 'checkout',
        'command': render.COMMAND_CHECKOUT,
        'image': render.IMAGE_RUNNER,
        'args': args,
        'mounts': _plan_mounts([
            dict(WORKSPACE_MOUNT),
            dict(TMP_MOUNT),
            {'name': CLONE_VOLUME_NAME, 'mountPath': CLONE_SECRET_MOUNT_PATH, 'readOnly': True},
        ]),
        'env': env,
    }


def checkout_container(job, *, image, scm_uri, ref, commit_sha, clone_username=None, clone_ca=False,
                       proxy_env=(), clone_auth_scheme=None):
    """Clones the repository at the job's frozen SHA (`checkout_step`, rendered with the runner image and the
    application pod's proxy variables, `proxy_environment`). The clone credential is mounted here and nowhere else."""
    step = checkout_step(job, scm_uri=scm_uri, ref=ref, commit_sha=commit_sha, clone_username=clone_username,
                         clone_ca=clone_ca, clone_auth_scheme=clone_auth_scheme)
    return render.render_container(step, images={render.IMAGE_RUNNER: image}, proxy_env=proxy_env)


#: MS-PUBLIC-01 review (finding 3): the scanners that read a configuration file of their own from the working directory
#: (`.grype.yaml`, `.syft.yaml`; also `.grype/config.yaml`, `.syft/config.yaml`), where it can name addresses the scanner
#: then asks (`db.update-url`, `external-sources.*`, the `*-base-url` and proxy keys of the catalogers). Trivy is not
#: here: it gets an empty `--config` instead (`_trivy_argv`) and keeps the repository as its working directory for
#: `.trivyignore`.
CWD_CONFIG_SCANNERS = frozenset({'Grype', 'Syft'})


def scanner_working_dir(scanner, job):
    """The working directory of a scanner step: the cloned repository, as always, except for a `CWD_CONFIG_SCANNERS`
    scanner of a job cloned without a token (`ms.clone_is_anonymous`), which runs from the workspace root so that
    anybody's repository does not hand it a configuration file. Their targets and report paths are absolute, so
    nothing else of the step changes; every other job's steps are what they were."""
    if scanner in CWD_CONFIG_SCANNERS and ms.clone_is_anonymous(job):
        return WORKSPACE_PATH
    return SOURCE_PATH


def scanner_step(task, job, *, settings=None, build_sandbox=False, nuget_sandbox=False, registry_ca=False):
    """One scanner task as an ordered init container (RUNNER-01 4.1: the step; `scanner_container` renders it).

    The agent records the scanner's exit code and a small metadata file in the
    shared workspace and exits 0 unless the scanner could not be started, which
    is what keeps one scanner's failure from withholding another's report.

    `build_sandbox` is True for the Dependency-Check task of a Job that has the build sandbox: the runner then gets
    `--require-build-resolution` and refuses to start the scan when the sandbox left no `resolve.json`. Every other
    container's arguments are what they were.

    MS-07N: `nuget_sandbox` is True for the Trivy task of a Job whose sandbox restores .NET projects. Trivy then sees the
    lock files the sandbox copied, read-only and nothing else of /build (`BUILD_TRIVY_MOUNT`); run-scanner scans them
    after the repository (`--build-deps`: Trivy takes one target, so the second pass and the merge are the runner's), and
    gets `--require-build-resolution` only when the scope has no manifest Trivy reads directly: then a sandbox that
    restored nothing must not leave a clean report.

    REG-CA-01: `registry_ca` is True for the Trivy Image task of a Job that froze an `oci` profile and has a registry CA
    Secret: the CA volume is mounted read-only and `SSL_CERT_DIR` names it next to the system directory. Every other
    container is what it was.
    """
    report_kinds = list(task.expected_report_kinds or [])
    if not report_kinds:
        raise ms.ManualScanConflict(
            N_('Task %(task_id)s (%(task_scanner)s) declares no expected report kind.'), task_id=task.id, task_scanner=task.scanner)
    report_kind = report_kinds[0]
    report_path = report_path_for(task, report_kind)
    argv = scanner_argv(task.scanner, report_path=report_path,
                        scope_paths=list(task.scope_paths or []),
                        settings=settings,
                        job=job)
    mounts = [dict(WORKSPACE_MOUNT), dict(TMP_MOUNT)]
    env = [{'name': 'HOME', 'value': '/tmp'}]
    if task.scanner == 'Trivy' and feed_registry_secret(job, settings):
        # INT-08 part 4: the feed login as a read-only file; DOCKER_CONFIG names its directory (a plain value).
        mounts.append(dict(FEED_REGISTRY_MOUNT))
        env.append(dict(FEED_REGISTRY_ENV))
    if task.scanner == 'Trivy Image' and (getattr(job, 'config_snapshot', None) or {}).get('image_registry_profile'):
        # MS-07C: the registry login as a read-only file, in this container only; DOCKER_CONFIG names its directory.
        mounts.append(dict(IMAGE_REGISTRY_MOUNT))
        env.append(dict(IMAGE_REGISTRY_ENV))
        if registry_ca:
            # REG-CA-01: the profile's own CA, read-only, next to the system certificates (a plain value).
            mounts.append(dict(REGISTRY_CA_MOUNT))
            env.append(dict(REGISTRY_CA_ENV))
    if task.scanner == 'Syft':
        env.append(dict(SYFT_ENV))
    if task.scanner == 'Grype':
        # MS-GRYPE-01: the database emptyDir, in this container only (admission `_grype_db_violations`). Grype never mounts
        # the scanner-db volume: a scan that selects it while that volume or the intel feed is set is refused earlier
        # (`ms.assert_grype_database_available`).
        mounts.append(dict(GRYPE_DB_MOUNT))
        env.extend(dict(item) for item in GRYPE_ENV)
    if task.scanner == 'Semgrep' and _semgrep_rules_volume(job) is not None:
        mounts.append(dict(SEMGREP_RULES_MOUNT))
    if task.scanner == 'Dependency-Check':
        # Manual scan 07-2: what the build sandbox resolved, read-only (admission rule 3).
        mounts.append(dict(BUILD_DEPCHECK_MOUNT))
    if task.scanner == 'Trivy' and nuget_sandbox:
        # MS-07N: only the copied lock files, read-only (admission rule 3).
        mounts.append(dict(BUILD_TRIVY_MOUNT))
    if uses_scanner_db_volume(task.scanner, job, settings) and _scanner_db_volume(job) is not None:
        # AIR-06: read-only, inside the writable /tmp emptyDir, so Trivy's scan cache stays writable.
        if task.scanner == 'Dependency-Check':
            # INT-09 part 9: the runner copies data/ from here into DEPCHECK_DATA_PATH (K5 = 2); no environment.
            mounts.append({'name': SCANNER_DB_VOLUME_NAME, 'mountPath': DEPCHECK_DB_PATH,
                           'subPath': DEPCHECK_DB_SUBPATH, 'readOnly': True})
        elif task.scanner == 'OSV-Scanner':
            mounts.append({'name': SCANNER_DB_VOLUME_NAME, 'mountPath': OSV_DB_PATH, 'subPath': 'osv',
                           'readOnly': True})
            env.append({'name': 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY', 'value': OSV_DB_PATH})
        else:
            mounts += [{'name': SCANNER_DB_VOLUME_NAME, 'mountPath': f'{TRIVY_CACHE_DIR}/{name}',
                        'subPath': f'trivy/{name}', 'readOnly': True} for name in ('db', 'java-db')]
            if task.scanner == 'Trivy' and feed_mode(job, settings):
                # INT-09-MVN-B: `--offline-scan` reads parents and BOMs from here; the updater always keeps the link
                # (an empty repository without seeds), so the subPath exists whenever the feed's volume is in use.
                mounts.append({'name': SCANNER_DB_VOLUME_NAME, 'mountPath': TRIVY_MAVEN_REPOSITORY_PATH,
                               'subPath': MAVEN_REPOSITORY_SUBPATH, 'readOnly': True})
    return {
        'name': SCANNER_CONTAINER_NAMES.get(task.scanner, f'scanner-{_slug(task.scanner)}'),
        'command': render.COMMAND_RUN_SCANNER,
        'image': render.IMAGE_RUNNER,
        'args': [
            '--scanner', task.scanner,
            '--report-kind', report_kind,
            '--report', report_path,
            '--exit-file', exit_code_path_for(task, report_kind),
            '--meta-file', meta_path_for(task),
            '--attempt', str(job.attempt),
        ] + (['--require-build-resolution'] if build_sandbox else [])
        + (_nuget_runner_flags(job) if task.scanner == 'Trivy' and nuget_sandbox else [])
        + (_gitleaks_runner_flags(job, settings) if task.scanner == 'Gitleaks' else []) + ['--'] + argv,
        'working_dir': scanner_working_dir(task.scanner, job),
        'mounts': _plan_mounts(mounts),
        'env': env,
    }


def scanner_container(task, job, *, image, settings=None, build_sandbox=False, nuget_sandbox=False,
                      registry_ca=False):
    """One scanner task as an ordered init container: `scanner_step`, rendered with the runner image and the scanner's
    requests and limits (`_scanner_resources`)."""
    step = scanner_step(task, job, settings=settings, build_sandbox=build_sandbox, nuget_sandbox=nuget_sandbox,
                        registry_ca=registry_ca)
    return render.render_container(step, images={render.IMAGE_RUNNER: image},
                                   resources=_scanner_resources(task.scanner, settings=settings))


def _nuget_runner_flags(job):
    """MS-07N: run-scanner's flags for a Trivy task whose Job restores .NET projects: `--require-build-resolution` when
    the scope froze no manifest Trivy reads directly (`supported` empty: a sandbox that restored nothing would leave a
    clean report), then `--build-deps /build/deps`."""
    supported = (getattr(job, 'scope_snapshot', None) or {}).get('supported')
    return ([] if supported else ['--require-build-resolution']) + [RUNNER_BUILD_DEPS_FLAG, BUILD_DEPS_PATH]


def uploader_step(job, tasks, *, attempt):
    """Delivers the reports. The only container holding the callback credential. RUNNER-01 4.1: the step's arguments
    start after `--callback-base <address>`, which the cluster writes (`render.UPLOAD_CALLBACK_FLAG`)."""
    args = [
        '--token-file', f'{CALLBACK_SECRET_MOUNT_PATH}/token',
        '--job', str(job.id),
        '--attempt', str(attempt),
        '--retries', '5',
        '--retry-delay', '10',
    ]
    for task in tasks:
        kinds = list(task.expected_report_kinds or [])
        # Manual scan 07-2: an artifact-only report (the build sandbox's `build_resolution`) goes before the scanner's
        # own report. The scanner's report can finish the job, and a finished job takes no further delivery.
        kinds = ([kind for kind in kinds if kind in ms.ARTIFACT_ONLY_REPORT_KINDS]
                 + [kind for kind in kinds if kind not in ms.ARTIFACT_ONLY_REPORT_KINDS])
        for report_kind in kinds:
            args += [
                '--report',
                ':'.join([
                    str(task.id),
                    str(attempt),
                    report_kind,
                    report_path_for(task, report_kind),
                    exit_code_path_for(task, report_kind),
                    meta_path_for(task),
                ]),
            ]
    return {
        'name': 'uploader',
        'command': render.COMMAND_UPLOAD_REPORT,
        'image': render.IMAGE_RUNNER,
        'args': args,
        'mounts': _plan_mounts([
            dict(WORKSPACE_MOUNT),
            dict(TMP_MOUNT),
            {'name': CALLBACK_VOLUME_NAME, 'mountPath': CALLBACK_SECRET_MOUNT_PATH,
             'readOnly': True},
        ]),
        'env': [{'name': 'HOME', 'value': '/tmp'}],
    }


def uploader_container(job, tasks, *, image, callback_base_url, attempt):
    """Delivers the reports. The only container holding the callback credential (`uploader_step`, rendered with the
    runner image and `--callback-base <callback_base_url>`)."""
    return render.render_container(uploader_step(job, tasks, attempt=attempt), images={render.IMAGE_RUNNER: image},
                                   callback_base_url=callback_base_url)


# ---------------------------------------------------------------------------
# Build sandbox (manual scan 07-2; plan internal plan MANUAL-SCAN-07, sections 1 to 3)
# ---------------------------------------------------------------------------
#: The init container that resolves a Maven or Gradle project's dependencies before Dependency-Check runs. It runs
#: repository build code (Gradle always, Maven build extensions), so it gets its own image, a read-only view of the
#: source, its own writable volumes, the registry credential as files and nothing else: no clone or callback
#: credential, no scanner database, no shared /tmp (admission rules 1 to 6, `k8s_job_render`). The sandbox image's entry
#: point (`SANDBOX_RESOLVE_COMMAND`) takes the argument list of plan section 1.5.
BUILD_PATH = '/build'
BUILD_SOURCE_PATH = '/build/src'
#: What the sandbox writes about each module (plan section 1.7). The Dependency-Check container reads it (part 07-3) and
#: hands it to the uploader as the task's `build_resolution` report.
BUILD_RESOLUTION_PATH = '/build/resolve.json'
SANDBOX_TMP_SIZE_LIMIT = '1Gi'
BUILD_REGISTRY_MOUNT_PATH = '/var/run/secrets/secops-build-registry'
#: The registry Secret's keys: the credential and, for basic authentication, the user name (a column, not secret, but
#: kept next to the password so the argument list carries neither).
BUILD_REGISTRY_SECRET_KEY = 'secret'
BUILD_REGISTRY_USERNAME_KEY = 'username'
#: How long the dependency resolution may take (plan section 1.6): a code constant, never more than the Job's deadline.
BUILD_RESOLVE_TIMEOUT_SECONDS = 1200
#: S3 = 1: with the intel feed off and no registry profile of the installation's own, the build resolves from public
#: Maven Central, as the scanners already reach the internet in that installation.
PUBLIC_BUILD_MIRROR = 'https://repo.maven.apache.org/maven2/'
PUBLIC_BUILD_REGISTRY_LABEL = 'maven-central'
#: The sandbox's container, volume and label names, its entry point, BUILD_DEPS_PATH and the admission rules' lists are
#: in `k8s_job_render` (the Kubernetes half, RUNNER-01 4.1).
DEFAULT_BUILD_SIZE_LIMIT = _registry_default('MANUAL_SCAN_BUILD_SIZE_LIMIT')
BUILD_DEPCHECK_MOUNT = {'name': BUILD_VOLUME_NAME, 'mountPath': BUILD_PATH, 'readOnly': True}
# -- MS-07N: .NET projects restored for Trivy (internal plan MS-07N, sections 2 to 6) ----------
#: The directory of the `build` volume holding the lock files the sandbox copied (`deps/<project dir>/packages.lock.json`,
#: `_root/` for the root project) is BUILD_DEPS_SUBPATH (`k8s_job_render`).
#: Trivy sees only that directory, read-only: never the overlay NuGet.Config, the NuGet cache or the source copy the
#: rest of /build holds (admission rule 3; Dependency-Check keeps its whole read-only /build).
BUILD_TRIVY_MOUNT = {'name': BUILD_VOLUME_NAME, 'mountPath': BUILD_DEPS_PATH, 'subPath': BUILD_DEPS_SUBPATH,
                     'readOnly': True}
#: Contract (07N-1, 07N-3): a sandbox run that restores .NET projects writes a copy of resolve.json here
#: (`--meta-copy`), so the Trivy container, which sees only `deps`, can read it.
BUILD_DEPS_RESOLUTION_PATH = '/build/deps/resolve.json'
#: run-scanner's flag naming the directory Trivy scans after the repository (contract, 07N-3).
RUNNER_BUILD_DEPS_FLAG = '--build-deps'
#: The attempt Secret's keys for a NuGet profile with basic authentication (the same Secret as the Maven credential's).
NUGET_SECRET_KEY = 'nuget-{id}-secret'
NUGET_USERNAME_KEY = 'nuget-{id}-username'


def registry_label(registry):
    """The pod label a build-registry NetworkPolicy overlay selects by: `build-registry-<id>` from the profile's database
    id (MS07-05). Never from its name: a name is free text an administrator types, and two names that differ in
    characters a label drops would share one overlay, or a name could spell the label of the public-internet overlay
    (`PUBLIC_BUILD_REGISTRY_LABEL`, the no-profile case only). None for a profile without a usable id."""
    profile_id = (registry or {}).get('id')
    if isinstance(profile_id, bool) or not isinstance(profile_id, int) or profile_id < 1:
        return None
    return f'build-registry-{profile_id}'


def frozen_build_registry(job, settings=None):
    """The registry profile the job froze (`build_registry`, a dict without the credential, or None), else the live
    one for a job built without the key."""
    snapshot = getattr(job, 'config_snapshot', None) or {}
    if 'build_registry' in snapshot:
        return snapshot['build_registry']
    return getattr(settings, 'build_registry', None) if settings is not None else None


def build_sandbox_plan(job, settings=None, attempt=None):
    """What the build sandbox of this job's attempt runs with, from the job's frozen snapshot: the image, the mirror
    address, the authentication type (and a custom header's name), the registry label and the name of the attempt's
    registry Secret (None when the profile needs no credential). The credential is not read here.

    Refused with a sentence: an image not pinned by digest, a profile the sandbox may not use (S4 = 1: https with TLS
    verification only), and no profile of the installation's own while the job runs in feed mode (K7)."""
    image = str(_snapshot_value(job, settings, 'build_image', '') or '').strip()
    if not ms.build_image_pinned(image):
        raise ms.ManualScanConflict(
            N_('Build-required SCA needs its build sandbox image: set MANUAL_SCAN_BUILD_IMAGE to an immutable '
               'reference (<image>@sha256:...).'))
    registry = frozen_build_registry(job, settings)
    refusal = ms.build_registry_refusal(registry)
    if refusal is not None:
        raise refusal
    if not registry and feed_mode(job, settings):
        raise ms.ManualScanConflict(
            N_('Build-required SCA is not started while the intel feed is on and no Maven registry profile of '
               'your own is enabled: the build would resolve its dependencies from public Maven Central. Add '
               'your Maven repository under Package Registries.'))
    attempt = job.attempt if attempt is None else int(attempt)
    if registry:
        label = registry_label(registry)
        if label is None:
            raise ms.ManualScanConflict(
                N_('The Maven registry profile %(name)s was frozen with this scan without its identity, so the build '
                   'sandbox cannot be given its network rules. Queue the scan again.'),
                name=str(registry.get('name') or ''))
        auth_type = str(registry.get('auth_type') or 'none')
        return {
            'image': image,
            'mirror': str(registry.get('base_url') or '').strip(),
            'auth_type': auth_type,
            'auth_header': str(registry.get('auth_header') or '').strip() if auth_type == 'header' else '',
            'profile': str(registry.get('name') or ''),
            'registry_label': label,
            'secret_name': build_registry_secret_name(job.id, attempt) if auth_type != 'none' else None,
            'secret_setting_key': str(registry.get('secret_setting_key') or '') if auth_type != 'none' else '',
            'username': str(registry.get('username') or '') if auth_type == 'basic' else '',
        }
    return {'image': image, 'mirror': PUBLIC_BUILD_MIRROR, 'auth_type': 'none', 'auth_header': '', 'profile': '',
            'registry_label': PUBLIC_BUILD_REGISTRY_LABEL, 'secret_name': None, 'secret_setting_key': '',
            'username': ''}


def build_registry_secret_data(plan, credential):
    """The registry Secret's data: the credential, and the user name for basic authentication."""
    data = {BUILD_REGISTRY_SECRET_KEY: credential}
    if plan.get('auth_type') == 'basic':
        data[BUILD_REGISTRY_USERNAME_KEY] = plan.get('username') or ''
    return data


def nuget_feed_label(profile_id):
    """`secops.io/nuget-feed-<id>` from a NuGet profile's database id (never its name, MS07-05); None for an unusable id."""
    if isinstance(profile_id, bool) or not isinstance(profile_id, int) or profile_id < 1:
        return None
    return f'{LABEL_NUGET_FEED_PREFIX}{profile_id}'


def nuget_sandbox_plan(job, settings=None):
    """MS-07N: how the build sandbox restores this job's .NET projects, from its frozen snapshot, or None when the job
    froze no `build_nuget_registries` (no Trivy, Build SCA off or no .NET project at enqueue: the Job is what it was).

    {'image', 'sources': [{'id', 'name', 'url', 'auth_type', 'username', 'secret_setting_key', 'label'}], 'public',
    'mirror', 'needs_secret'}: `mirror` is True in feed mode (K4 a, the one profile replaces every source), `public` True
    when nuget.org may be reached without a profile (feed off). No credential is read here. Refused with a sentence: an
    image not pinned by digest, a profile the sandbox may not use, and feed mode without exactly one profile."""
    snapshot = getattr(job, 'config_snapshot', None) or {}
    if 'build_nuget_registries' not in snapshot:
        return None
    image = str(snapshot.get('build_image') or '').strip()
    if not ms.build_image_pinned(image):
        raise ms.ManualScanConflict(
            N_('Build-required SCA needs its build sandbox image: set MANUAL_SCAN_BUILD_IMAGE to an immutable '
               'reference (<image>@sha256:...).'))
    profiles = list(snapshot.get('build_nuget_registries') or [])
    feed = feed_mode(job, settings)
    public = bool(snapshot.get('build_nuget_public')) and not feed
    if feed and len(profiles) != 1:
        raise ms.ManualScanConflict(ms.NUGET_FEED_PROFILE_MISSING)
    sources = []
    for profile in profiles:
        refusal = ms.nuget_registry_refusal(profile)
        if refusal is not None:
            raise refusal
        basic = str(profile.get('auth_type') or 'none') == 'basic'
        sources.append({'id': profile['id'], 'name': str(profile.get('name') or ''),
                        'url': str(profile.get('base_url') or '').strip(),
                        'auth_type': 'basic' if basic else 'none',
                        'username': str(profile.get('username') or '') if basic else '',
                        'secret_setting_key': str(profile.get('secret_setting_key') or '') if basic else '',
                        'label': nuget_feed_label(profile['id'])})
    sources.sort(key=lambda source: source['id'])
    return {'image': image, 'sources': sources, 'public': public, 'mirror': feed,
            'needs_secret': any(source['auth_type'] == 'basic' for source in sources)}


def nuget_secret_data(nuget, credentials):
    """The attempt Secret's NuGet keys: `nuget-<id>-secret` and `nuget-<id>-username` for each profile with basic
    authentication; `credentials` maps a profile id to its credential, read at dispatch."""
    data = {}
    for source in (nuget or {}).get('sources') or ():
        if source['auth_type'] == 'basic':
            data[NUGET_SECRET_KEY.format(id=source['id'])] = credentials[source['id']]
            data[NUGET_USERNAME_KEY.format(id=source['id'])] = source['username']
    return data


def nuget_labels(nuget):
    """The pod labels of a sandbox that restores .NET projects: one per frozen profile, and nuget.org's when public."""
    labels = {}
    for source in (nuget or {}).get('sources') or ():
        labels[source['label']] = 'true'
    if (nuget or {}).get('public'):
        labels[LABEL_NUGET_PUBLIC] = 'true'
    return labels


def nuget_sandbox_args(nuget):
    """The sandbox's NuGet arguments (plan section 3.2): `--nuget-mirror=<id>=<url>` in feed mode, else
    `--nuget-source=<id>=<url>` per profile and `--nuget-public` while nuget.org is public. The id is digits, so the
    sandbox splits at the first `=`. A profile with basic authentication has its two files in --credential-dir."""
    if nuget['mirror']:
        return [f"--nuget-mirror={source['id']}={source['url']}" for source in nuget['sources']]
    return ([f"--nuget-source={source['id']}={source['url']}" for source in nuget['sources']]
            + (['--nuget-public'] if nuget['public'] else []))


def job_sandbox_plan(job, tasks, settings=None, attempt=None):
    """The build sandbox of this attempt, or None when the Job has none.

    A Dependency-Check task brings it as before (`build_sandbox_plan`, Maven and Gradle; that function's plan, unchanged,
    so such a Job is what it was). MS-07N: a Trivy task of a job that froze `build_nuget_registries` adds `nuget`
    (`nuget_sandbox_plan`). Without Dependency-Check the plan has no Maven mirror (`mirror` None, no Maven profile and no
    `build-registry` label), and the attempt Secret is written when a NuGet profile has a credential even if the Maven
    profile has none."""
    scanners = {task.scanner for task in tasks}
    jvm = build_sandbox_plan(job, settings, attempt=attempt) if 'Dependency-Check' in scanners else None
    nuget = nuget_sandbox_plan(job, settings) if 'Trivy' in scanners else None
    if nuget is None:
        return jvm
    attempt = job.attempt if attempt is None else int(attempt)
    plan = dict(jvm) if jvm is not None else {
        'image': nuget['image'], 'mirror': None, 'auth_type': 'none', 'auth_header': '', 'profile': '',
        'registry_label': None, 'secret_name': None, 'secret_setting_key': '', 'username': ''}
    plan['nuget'] = nuget
    if nuget['needs_secret'] and not plan['secret_name']:
        plan['secret_name'] = build_registry_secret_name(job.id, attempt)
    return plan


def build_size_limit(settings=None):
    """MANUAL_SCAN_BUILD_SIZE_LIMIT: the size of the `build` emptyDir, and the limit the sandbox's source copy is held to
    (`--size-limit`), so the two are one value."""
    if settings is None:
        return str(DEFAULT_BUILD_SIZE_LIMIT)
    return str(settings._get('MANUAL_SCAN_BUILD_SIZE_LIMIT', DEFAULT_BUILD_SIZE_LIMIT))


def build_sandbox_step(task, plan, *, deadline_seconds, settings=None, registry_ca=False):
    """The `build-sandbox` init container for the Dependency-Check task (plan section 1); RUNNER-01 4.1: the step,
    `build_sandbox_container` renders it.

    Its arguments are the `resolve-deps` contract of plan section 1.5: addresses, the authentication type and a header's
    name are plain values; the credential is only in the mounted directory. Its view of the source is read-only (the
    sandbox copies it into /build/src first); /build and /tmp are its own emptyDirs."""
    nuget = plan.get('nuget')
    jvm = bool(plan.get('mirror'))
    # MS-07N: `--tool auto` resolves Maven and Gradle as before; `--tool dotnet` restores only .NET projects (a Job with
    # Trivy and no Dependency-Check), and `--with-dotnet` adds them to `auto` (a Job with both).
    args = ['--tool', 'auto' if jvm else 'dotnet', '--source', BUILD_SOURCE_PATH, '--out', BUILD_DEPS_PATH]
    if jvm:
        args += ['--mirror', plan['mirror'], '--auth-type', plan['auth_type']]
        if plan['auth_type'] == 'header':
            args += ['--auth-header', plan['auth_header']]
    args += ['--credential-dir', BUILD_REGISTRY_MOUNT_PATH]
    if registry_ca:
        # REG-CA-01: the registry profiles' CA certificates; the sandbox builds its truststore from this file (part 3).
        args += ['--ca-file', REGISTRY_CA_FILE]
    if nuget:
        args += (['--with-dotnet'] if jvm else []) + nuget_sandbox_args(nuget)
    for path in list(task.scope_paths or []):
        args.append(f'--scope={path}')
    args += ['--size-limit', build_size_limit(settings),
             '--timeout', str(max(60, min(BUILD_RESOLVE_TIMEOUT_SECONDS, int(deadline_seconds)))),
             '--meta', BUILD_RESOLUTION_PATH]
    if nuget:
        args += ['--meta-copy', BUILD_DEPS_RESOLUTION_PATH]
    mounts = [
        {'name': 'workspace', 'mountPath': SOURCE_PATH, 'subPath': 'src', 'readOnly': True},
        {'name': BUILD_VOLUME_NAME, 'mountPath': BUILD_PATH},
        {'name': SANDBOX_TMP_VOLUME_NAME, 'mountPath': '/tmp'},
    ]
    if plan['secret_name']:
        mounts.append({'name': BUILD_REGISTRY_VOLUME_NAME, 'mountPath': BUILD_REGISTRY_MOUNT_PATH, 'readOnly': True})
    if registry_ca:
        mounts.append(dict(REGISTRY_CA_MOUNT))
    return {
        'name': BUILD_SANDBOX_CONTAINER,
        'command': render.COMMAND_BUILD_SANDBOX,
        'image': render.IMAGE_BUILD,
        'args': args,
        'mounts': _plan_mounts(mounts),
        'env': [{'name': 'HOME', 'value': '/tmp'}],
    }


def build_sandbox_container(task, plan, *, deadline_seconds, settings=None, registry_ca=False):
    """The `build-sandbox` init container for the Dependency-Check task (plan section 1): `build_sandbox_step`, rendered
    with the frozen build image and the sandbox's own requests and limits."""
    from services.setting_registry import BUILD_SANDBOX_RESOURCE_ROW
    step = build_sandbox_step(task, plan, deadline_seconds=deadline_seconds, settings=settings, registry_ca=registry_ca)
    return render.render_container(step, images={render.IMAGE_BUILD: plan['image']},
                                   resources=_scanner_resources(BUILD_SANDBOX_RESOURCE_ROW, settings=settings))


def build_sandbox_plan_volumes(plan, *, size_limit):
    """RUNNER-01 4.1: the sandbox's volumes as the plan names them: /build (`size_limit`, `build_size_limit`: part
    4.2a made it the plan's literal, the same value as the sandbox's `--size-limit`), its own /tmp, and the attempt's
    `build-registry` credential when the profile has one (owner read only)."""
    volumes = [{'name': BUILD_VOLUME_NAME, 'type': render.VOLUME_SCRATCH, 'size_limit': str(size_limit)},
               {'name': SANDBOX_TMP_VOLUME_NAME, 'type': render.VOLUME_SCRATCH, 'size_limit': SANDBOX_TMP_SIZE_LIMIT}]
    if plan['secret_name']:
        volumes.append({'name': BUILD_REGISTRY_VOLUME_NAME, 'type': render.VOLUME_CREDENTIAL,
                        'credential': render.CREDENTIAL_BUILD_REGISTRY, 'mode': 0o400})
    return volumes


def build_sandbox_volumes(plan, settings):
    """The sandbox's volumes: /build (MANUAL_SCAN_BUILD_SIZE_LIMIT), its own /tmp, and the registry Secret when the
    profile has a credential (owner read only)."""
    cluster = {'secret_names': {render.CREDENTIAL_BUILD_REGISTRY: plan['secret_name']}}
    return [render.render_volume(volume, cluster)
            for volume in build_sandbox_plan_volumes(plan, size_limit=build_size_limit(settings))]


def _scratch(name, *, size_limit=None, size_limit_from=None):
    volume = {'name': name, 'type': render.VOLUME_SCRATCH}
    if size_limit_from is not None:
        volume['size_limit_from'] = size_limit_from
    else:
        volume['size_limit'] = size_limit
    return volume


def _credential(name, credential, mode):
    return {'name': name, 'type': render.VOLUME_CREDENTIAL, 'credential': credential, 'mode': mode}


def _policy(job):
    """The frozen policy inputs admission reads that the Job does not always show: the feed login Secret the job froze
    (`admission_violations(feed_credential_secret=...)`, as `scan_runner_service._submit` passes it)."""
    return {'feed_credential_secret': (getattr(job, 'config_snapshot', None) or {}).get('feed_credential_secret')}


def job_manifest_inputs(job, tasks, *, callback_base_url, callback_secret,
                        clone_secret, namespace=None, service_account=None,
                        settings=None, attempt=None, workspace_size_limit=None,
                        tmp_size_limit=None,
                        ttl_seconds_after_finished=POD_TTL_SECONDS_AFTER_FINISHED,
                        extra_labels=None, clone_username=None, clone_ca=False, proxy_env=(),
                        clone_auth_scheme=None, clone_uri=None, registry_ca_secret=None):
    """RUNNER-01 part 4.1: `build_job_manifest`'s two plain values, `(plan, cluster)` (`k8s_job_render` describes both).

    Everything the job, its snapshot and the settings decide is read here, exactly as `build_job_manifest` read it
    before (the same settings, the same number of times, the same refusals in the same order);
    `render.render_job_manifest(plan, cluster)` then reads nothing else. A DAST job's inputs are
    `dast_job_manifest_inputs`'s.
    """
    settings = settings or ms.get_settings()
    if is_dast_job(job):
        # DAST-20-B: a web address, not a repository: no checkout, no clone Secret (`build_dast_job_manifest`).
        return dast_job_manifest_inputs(job, tasks, callback_base_url=callback_base_url,
                                        callback_secret=callback_secret, namespace=namespace,
                                        service_account=service_account, settings=settings, attempt=attempt,
                                        workspace_size_limit=workspace_size_limit, tmp_size_limit=tmp_size_limit,
                                        ttl_seconds_after_finished=ttl_seconds_after_finished)
    from services.setting_registry import BUILD_SANDBOX_RESOURCE_ROW
    namespace = namespace or job.k8s_namespace or settings.namespace
    service_account = service_account or str(
        settings._get('MANUAL_SCAN_SERVICE_ACCOUNT', _registry_default('MANUAL_SCAN_SERVICE_ACCOUNT')))
    attempt = job.attempt if attempt is None else int(attempt)
    task_list = sorted(tasks, key=lambda t: (t.scanner or '', t.id))
    if not task_list:
        raise ms.ManualScanConflict(N_('A manual scan job with no tasks cannot be dispatched.'))
    for task in task_list:
        if task.scanner in DAST_SCANNERS:
            raise ms.ManualScanConflict(N_('A DAST scanner runs only in a DAST scan job.'))
        if not scanner_is_supported(task.scanner):
            raise ms.ManualScanConflict(
                N_('Scanner %(task_scanner)r has no runner adapter in this deployment.'), task_scanner=task.scanner)
        if task.scanner == 'Dependency-Check' and not settings.build_sca_enabled:
            raise ms.ManualScanConflict(
                N_('Build-required SCA (Dependency-Check) is disabled by configuration.'))
        if task.scanner == 'Trivy Image' and not settings.image_scan_enabled:
            raise ms.ManualScanConflict(
                N_('Container image scanning is disabled by configuration.'))
    # INT-09 part 6: the feed may have been switched on after the scan was queued; what the runner would read from
    # outside the feed is refused here with a sentence, from the job's frozen volumes and rule sets.
    ms.assert_scanner_data_allowed(settings, [task.scanner for task in task_list],
                                   getattr(job, 'config_snapshot', None))
    # MS-GRYPE-01: Grype downloads its database; an installation that scans offline has no database for it yet.
    ms.assert_grype_database_available(settings, [task.scanner for task in task_list],
                                       getattr(job, 'config_snapshot', None))
    # PROD-02-F2-4: and, with the Registry switch off, no Registry pack in a rule set frozen before it was turned off.
    ms.assert_semgrep_rules_allowed(settings, [task.scanner for task in task_list],
                                    getattr(job, 'config_snapshot', None))

    image = agent_image(settings)
    # Manual scan 07-2: a Dependency-Check task brings the build sandbox, and only then (every other Job is what it
    # was, byte for byte: tests/fixtures/manual_scan_07_golden_manifests.json). MS-07N: so does a Trivy task of a job
    # that froze `build_nuget_registries` (`job_sandbox_plan`).
    sandbox = job_sandbox_plan(job, task_list, settings, attempt=attempt)
    jvm_sandbox = sandbox is not None and any(t.scanner == 'Dependency-Check' for t in task_list)
    nuget_sandbox = sandbox is not None and bool(sandbox.get('nuget'))
    labels = {}
    if sandbox is not None:
        labels[LABEL_BUILD_SANDBOX] = 'true'
        if sandbox.get('registry_label'):
            labels[LABEL_BUILD_REGISTRY] = sandbox['registry_label']
        labels.update(nuget_labels(sandbox.get('nuget')))
    # MS-07C: a Trivy Image task whose scan froze an image registry profile brings that registry's login and a pod
    # label for the network overlay; no profile frozen, and the Job is what it was, byte for byte.
    image_registry = (image_registry_plan(job, attempt=attempt)
                      if any(t.scanner == 'Trivy Image' for t in task_list) else None)
    if image_registry is not None and sandbox is not None:
        # The label is per pod: the build sandbox would share the registry's network rule (refused when the scan is queued).
        raise ms.ManualScanConflict(ms.IMAGE_REGISTRY_WITH_BUILD_SANDBOX, host=image_registry['host'])
    if image_registry is not None:
        labels[LABEL_IMAGE_REGISTRY] = image_registry['label']
    # Never hand the runner more time than the job's own deadline leaves, and never less than a minute.
    deadline_seconds = _deadline_seconds(job, settings)

    workspace_limit = workspace_size_limit or settings._get(
        'MANUAL_SCAN_WORKSPACE_SIZE_LIMIT', DEFAULT_WORKSPACE_SIZE_LIMIT)
    tmp_limit = tmp_size_limit or settings._get(
        'MANUAL_SCAN_TMP_SIZE_LIMIT', DEFAULT_TMP_SIZE_LIMIT)

    steps = []
    if any(t.scanner != 'Trivy Image' for t in task_list):
        steps.append(checkout_step(job, scm_uri=clone_uri or job.scm_uri, ref=job.ref, commit_sha=job.commit_sha,
                                   clone_username=clone_username, clone_ca=clone_ca,
                                   clone_auth_scheme=clone_auth_scheme))
    sandbox_placed = False
    for task in task_list:
        consumes = ((task.scanner == 'Dependency-Check' and jvm_sandbox)
                    or (task.scanner == 'Trivy' and nuget_sandbox))
        if consumes and not sandbox_placed:
            # Right before the first scanner that reads it: init containers run in order, so it starts once the sandbox
            # is done (MS-07N: Dependency-Check sorts before Trivy, so a Job with both has it before Dependency-Check).
            sandbox_step = build_sandbox_step(task, sandbox, deadline_seconds=deadline_seconds, settings=settings,
                                              registry_ca=bool(registry_ca_secret))
            # Part 4.2a: the requests and limits are the plan's (the job answer carries them).
            sandbox_step['resources'] = _scanner_resources(BUILD_SANDBOX_RESOURCE_ROW, settings=settings)
            steps.append(sandbox_step)
            sandbox_placed = True
        step = scanner_step(task, job, settings=settings,
                            build_sandbox=task.scanner == 'Dependency-Check' and jvm_sandbox,
                            nuget_sandbox=task.scanner == 'Trivy' and nuget_sandbox,
                            registry_ca=bool(registry_ca_secret) and image_registry is not None)
        step['resources'] = _scanner_resources(task.scanner, settings=settings)
        steps.append(step)
    steps.append(uploader_step(job, task_list, attempt=attempt))

    secret_names = {render.CREDENTIAL_CLONE: clone_secret, render.CREDENTIAL_CALLBACK: callback_secret}
    volumes = [
        _scratch('workspace', size_limit_from='workspace'),
        _scratch('tmp', size_limit_from='tmp'),
        _credential(CLONE_VOLUME_NAME, render.CREDENTIAL_CLONE, 0o400),
        _credential(CALLBACK_VOLUME_NAME, render.CREDENTIAL_CALLBACK, 0o400),
    ]
    rules_volume = _semgrep_rules_plan_volume(job)
    if rules_volume is not None and any(t.scanner == 'Semgrep' for t in task_list):
        volumes.append(rules_volume)
    db_volume = _scanner_db_plan_volume(job)
    if db_volume is not None and any(uses_scanner_db_volume(t.scanner, job, settings) for t in task_list):
        volumes.append(db_volume)
    if any(t.scanner == 'Grype' for t in task_list):
        # MS-GRYPE-01: disk-backed (no `medium: Memory`: 3.5 GiB of RAM is not what the limit is for), with a size limit.
        volumes.append(_scratch(GRYPE_DB_VOLUME_NAME, size_limit=GRYPE_DB_SIZE_LIMIT))
    feed_secret = feed_registry_secret(job, settings)
    if feed_secret and any(t.scanner == 'Trivy' for t in task_list):
        volumes.append(feed_registry_plan_volume(feed_secret))
    if image_registry is not None:
        volumes.append(image_registry_plan_volume())
        secret_names[render.CREDENTIAL_IMAGE_REGISTRY] = image_registry['secret_name']
    if sandbox is not None:
        volumes.extend(build_sandbox_plan_volumes(sandbox, size_limit=build_size_limit(settings)))
        if sandbox['secret_name']:
            secret_names[render.CREDENTIAL_BUILD_REGISTRY] = sandbox['secret_name']
    if registry_ca_secret:
        secret_names[render.CREDENTIAL_REGISTRY_CA] = registry_ca_secret
        if sandbox is not None or image_registry is not None:
            volumes.append(registry_ca_plan_volume())

    plan = {
        'kind': 'repository',
        'job_id': job.id,
        'attempt': attempt,
        'timeout': deadline_seconds,
        'labels': labels,
        'annotations': {
            'secops.io/commit-sha': job.commit_sha,
            'secops.io/ref': job.ref,
            'secops.io/scm-project': job.scm_project_path or '',
            'secops.io/environment-id': str(job.environment_id),
        },
        'images': {render.IMAGE_ZAP: None, render.IMAGE_BUILD: sandbox['image'] if sandbox is not None else None},
        'policy': _policy(job),
        'steps': steps,
        'volumes': volumes,
    }
    cluster = {
        'namespace': namespace,
        'service_account': service_account,
        'runner_image': image,
        'callback_base_url': callback_base_url,
        'workspace_size_limit': str(workspace_limit),
        'tmp_size_limit': str(tmp_limit),
        'ttl_seconds_after_finished': int(ttl_seconds_after_finished),
        'extra_labels': dict(extra_labels or {}),
        'proxy_env': [{'name': entry['name'], 'value': entry['value']} for entry in proxy_env or ()],
        'secret_names': secret_names,
        'config_map_names': {},
    }
    return plan, cluster


def build_job_manifest(job, tasks, *, callback_base_url, callback_secret,
                       clone_secret, namespace=None, service_account=None,
                       settings=None, attempt=None, workspace_size_limit=None,
                       tmp_size_limit=None,
                       ttl_seconds_after_finished=POD_TTL_SECONDS_AFTER_FINISHED,
                       extra_labels=None, clone_username=None, clone_ca=False, proxy_env=(),
                       clone_auth_scheme=None, clone_uri=None, registry_ca_secret=None):
    """The complete Kubernetes Job for one attempt of one manual scan.

    Pure: it reads the job's frozen snapshot and nothing else, so the same call
    with the same job produces the same manifest. That is what makes "adopt the
    existing Job" possible after a lost submit response. The clone options
    (`checkout_container`) come from the caller, which reads the connection.

    RUNNER-01 part 4.1: a thin wrapper. `job_manifest_inputs` gathers the plan (what runs) and the cluster value (how it
    runs) from the job, its snapshot and the settings; `k8s_job_render.render_job_manifest` turns them into the Job.

    INTG-08 part C: `clone_uri` is the address the checkout clones when the
    provider names one (`scan_runner_service.clone_options`: Bitbucket's and,
    since sec-082b, Azure DevOps' `clone_url()`); None clones the job's
    `scm_uri`, so every other Job is the one it was, byte for byte.

    REG-CA-01 part 2: `registry_ca_secret` is the name of the attempt's registry CA Secret (`registry_ca_secret_name`),
    None for a Job whose registry profiles have no CA: then no volume, mount, argument or variable is added. With it, the
    volume is read-only in `build-sandbox` (`--ca-file`) and in the Trivy Image container of a Job that froze an `oci`
    profile (`SSL_CERT_DIR`), and nowhere else.
    """
    plan, cluster = job_manifest_inputs(
        job, tasks, callback_base_url=callback_base_url, callback_secret=callback_secret, clone_secret=clone_secret,
        namespace=namespace, service_account=service_account, settings=settings, attempt=attempt,
        workspace_size_limit=workspace_size_limit, tmp_size_limit=tmp_size_limit,
        ttl_seconds_after_finished=ttl_seconds_after_finished, extra_labels=extra_labels,
        clone_username=clone_username, clone_ca=clone_ca, proxy_env=proxy_env, clone_auth_scheme=clone_auth_scheme,
        clone_uri=clone_uri, registry_ca_secret=registry_ca_secret)
    return render.render_job_manifest(plan, cluster)


def _deadline_seconds(job, settings):
    """`activeDeadlineSeconds`: the job timeout, never more than the job's own deadline leaves, never less than 60."""
    deadline_seconds = settings.job_timeout_minutes * 60
    if job.deadline_at is not None:
        remaining = int((ms.as_utc(job.deadline_at) - ms._now()).total_seconds())
        deadline_seconds = max(60, min(deadline_seconds, remaining))
    return deadline_seconds


def dast_job_manifest_inputs(job, tasks, *, callback_base_url, callback_secret, namespace=None, service_account=None,
                             settings=None, attempt=None, workspace_size_limit=None, tmp_size_limit=None,
                             ttl_seconds_after_finished=POD_TTL_SECONDS_AFTER_FINISHED):
    """RUNNER-01 part 4.1: `build_dast_job_manifest`'s two plain values, `(plan, cluster)`, read exactly as it read them
    before (`job_manifest_inputs` for a repository job)."""
    from services import dast_target
    settings = settings or ms.get_settings()
    namespace = namespace or job.k8s_namespace or settings.namespace
    service_account = service_account or str(
        settings._get('MANUAL_SCAN_SERVICE_ACCOUNT', _registry_default('MANUAL_SCAN_SERVICE_ACCOUNT')))
    attempt = job.attempt if attempt is None else int(attempt)
    task_list = sorted(tasks, key=lambda t: (t.scanner or '', t.id))
    if len(task_list) != 1 or task_list[0].scanner != ZAP_SCANNER:
        raise ms.ManualScanConflict(N_('A DAST scan job runs exactly one ZAP task.'))
    task = task_list[0]
    runner = agent_image(settings)
    zap_ref = zap_image(settings)
    target = dast_target.parse_target(_zap_snapshot_target(job))
    # DAST-20-D: the scan login, from the snapshot (None: no Secret volume, no mount, no flag; part B's Job).
    login = dast_login_plan(job, attempt)
    # DAST-20-E: the API scan (None: a web scan, part B's Job).
    api = dast_api_plan(job, attempt)
    workspace_limit = workspace_size_limit or settings._get(
        'MANUAL_SCAN_WORKSPACE_SIZE_LIMIT', DEFAULT_WORKSPACE_SIZE_LIMIT)
    tmp_limit = tmp_size_limit or settings._get('MANUAL_SCAN_TMP_SIZE_LIMIT', DEFAULT_TMP_SIZE_LIMIT)
    deadline_seconds = _deadline_seconds(job, settings)
    steps = [runner_tools_step()] + ([zap_home_seed_step()] if api is not None else [])
    zap = zap_step(task, job, settings=settings, login=login, api=api)
    zap['resources'] = _scanner_resources(task.scanner, settings=settings)
    steps += [zap, uploader_step(job, task_list, attempt=attempt)]

    secret_names = {render.CREDENTIAL_CALLBACK: callback_secret}
    config_map_names = {}
    volumes = [
        _scratch('workspace', size_limit_from='workspace'),
        _scratch('tmp', size_limit_from='tmp'),
        _credential(CALLBACK_VOLUME_NAME, render.CREDENTIAL_CALLBACK, 0o400),
        _scratch(RUNNER_TOOLS_VOLUME, size_limit='64Mi'),
        _scratch(ZAP_WORK_VOLUME, size_limit_from='tmp'),
        _scratch(ZAP_HOME_VOLUME, size_limit_from='tmp'),
    ]
    if login:
        volumes.append(_credential(DAST_LOGIN_VOLUME, render.CREDENTIAL_DAST_LOGIN, 0o440))
        secret_names[render.CREDENTIAL_DAST_LOGIN] = login['secret_name']
    if api is not None and api.get('config_map'):
        volumes.append({'name': DAST_SPEC_VOLUME, 'type': render.VOLUME_FILE, 'file': render.FILE_DAST_SPEC,
                        'mode': 0o444})
        config_map_names[render.FILE_DAST_SPEC] = api['config_map']

    plan = {
        'kind': 'dast',
        'job_id': job.id,
        'attempt': attempt,
        'timeout': deadline_seconds,
        'labels': {LABEL_KIND: 'dast'},
        'annotations': {
            'secops.io/target-host': target.host,
            'secops.io/environment-id': str(job.environment_id),
        },
        'images': {render.IMAGE_ZAP: zap_ref, render.IMAGE_BUILD: None},
        'policy': _policy(job),
        'steps': steps,
        'volumes': volumes,
    }
    cluster = {
        'namespace': namespace,
        'service_account': service_account,
        'runner_image': runner,
        'callback_base_url': callback_base_url,
        'workspace_size_limit': str(workspace_limit),
        'tmp_size_limit': str(tmp_limit),
        'ttl_seconds_after_finished': int(ttl_seconds_after_finished),
        'extra_labels': {},
        'proxy_env': [],
        'secret_names': secret_names,
        'config_map_names': config_map_names,
    }
    return plan, cluster


def build_dast_job_manifest(job, tasks, *, callback_base_url, callback_secret, namespace=None, service_account=None,
                            settings=None, attempt=None, workspace_size_limit=None, tmp_size_limit=None,
                            ttl_seconds_after_finished=POD_TTL_SECONDS_AFTER_FINISHED):
    """The Kubernetes Job of one attempt of a DAST scan (DAST-20-B, plan 2.1). Pure, like `build_job_manifest`:

      initContainers: [runner-tools (runner image), scanner-zap (ZAP image)]
      containers:     [uploader (runner image)]

    No checkout container, no clone Secret and no `clone-credential` volume (nothing is cloned); the callback Secret is
    mounted into the uploader only, as in every Job. The ZAP image is `zap_image` (refused without its digest), the
    runner image `agent_image`. Labels add `secops.io/kind: dast`; the annotations name the target host instead of a
    commit. RUNNER-01 part 4.1: `dast_job_manifest_inputs`, rendered by `k8s_job_render.render_job_manifest`."""
    plan, cluster = dast_job_manifest_inputs(
        job, tasks, callback_base_url=callback_base_url, callback_secret=callback_secret, namespace=namespace,
        service_account=service_account, settings=settings, attempt=attempt,
        workspace_size_limit=workspace_size_limit, tmp_size_limit=tmp_size_limit,
        ttl_seconds_after_finished=ttl_seconds_after_finished)
    return render.render_job_manifest(plan, cluster)


SERVICE_ACCOUNT_DIR = '/var/run/secrets/kubernetes.io/serviceaccount'

#: Raised (as a `K8sError`, so every reader that already degrades on an API error degrades on this) when a call has no
#: runner namespace. Log text, never shown to a person: the readiness row `namespace` says it in the viewer's language.
NAMESPACE_NOT_CONFIGURED = 'The runner namespace is not configured (MANUAL_SCAN_NAMESPACE).'


def default_client(settings=None):
    """The client the dispatcher and the cleanup sweep talk to the API with.

    In production this is in-cluster configuration and nothing else: the pod's
    own service account token, its CA bundle and the `KUBERNETES_SERVICE_*`
    environment. That path is unchanged and stays the default.

    A deployment that is NOT inside the target cluster -- the non-prod
    acceptance the board requires before this feature can be called done, run
    from a workstation against a disposable cluster -- has no service account
    directory to read. `MANUAL_SCAN_K8S_API_URL` plus a token file makes that
    case expressible instead of impossible.

    The token is read from a FILE, never from a setting value: a live cluster
    credential does not belong in `system_setting`, where it would be readable
    by anything that can read settings and would outlive its rotation.
    """
    settings = settings or ms.get_settings()
    api_url = str(settings._get('MANUAL_SCAN_K8S_API_URL', '')).strip()
    if not api_url:
        return K8sApiClient(namespace=settings.namespace)

    token_file = str(settings._get('MANUAL_SCAN_K8S_TOKEN_FILE', '')).strip()
    if not token_file:
        raise ms.ManualScanConflict(
            N_('MANUAL_SCAN_K8S_API_URL is set but MANUAL_SCAN_K8S_TOKEN_FILE is not; an external cluster needs a credential to talk to.'))
    try:
        with open(token_file) as handle:
            token = handle.read().strip()
    except OSError as exc:
        raise ms.ManualScanConflict(
            N_('MANUAL_SCAN_K8S_TOKEN_FILE (%(token_file)s) could not be read: %(exc)s'), token_file=token_file, exc=str(exc))
    if not token:
        raise ms.ManualScanConflict(
            N_('MANUAL_SCAN_K8S_TOKEN_FILE (%(token_file)s) is empty.'), token_file=token_file)

    ca_cert = str(settings._get('MANUAL_SCAN_K8S_CA_CERT_FILE', '')).strip() or None
    if ca_cert and not os.path.exists(ca_cert):
        raise ms.ManualScanConflict(
            N_('MANUAL_SCAN_K8S_CA_CERT_FILE (%(ca_cert)s) does not exist.'), ca_cert=ca_cert)
    # No CA file means the platform trust store, never "skip verification":
    # an unverified API connection is how a dispatcher gets talked into
    # creating Jobs somewhere it did not intend to.
    return K8sApiClient(host=api_url, token=token, ca_cert=ca_cert,
                        namespace=settings.namespace)


#: The most one `pod_logs` call returns (the API server is asked for `limitBytes`, and the HTTP client reads no more).
LOG_READ_MAX_BYTES = 65536


class K8sApiClient:
    """Minimal Kubernetes REST client over the in-cluster service account.

    Only the calls this feature needs. Everything goes through `_request`,
    which delegates to an injectable `transport` -- a callable with the
    signature ``transport(method, path, body) -> (status, payload)``. Tests
    pass a fake; production uses `_http_request`.
    """

    def __init__(self, *, host=None, token=None, ca_cert=None, namespace=None,
                 transport=None, timeout=20, verify=None):
        self.timeout = timeout
        self._explicit_host = host
        self._explicit_token = token
        self._explicit_ca_cert = ca_cert
        self._explicit_namespace = namespace
        self._transport = transport
        self._verify_override = verify

    # -- in-cluster configuration -----------------------------------------
    def namespace(self):
        """The runner namespace this client was built for (`MANUAL_SCAN_NAMESPACE`, passed by `default_client`).

        OSS-01 P4h: there is no fallback. The pod's own namespace (the service-account file) and `default` used to
        stand in when none was given; an installation that has not named its runner namespace now gets an error
        here, before any request is made, instead of Jobs and Secrets in a namespace nobody chose.
        """
        if self._explicit_namespace:
            return self._explicit_namespace
        raise K8sError(NAMESPACE_NOT_CONFIGURED)

    def _token(self):
        if self._explicit_token:
            return self._explicit_token
        try:
            with open(f'{SERVICE_ACCOUNT_DIR}/token') as handle:
                return handle.read().strip()
        except OSError:
            return None

    def _ca_cert(self):
        if self._explicit_ca_cert:
            return self._explicit_ca_cert
        path = f'{SERVICE_ACCOUNT_DIR}/ca.crt'
        return path if os.path.exists(path) else None

    def _host(self):
        if self._explicit_host:
            return self._explicit_host.rstrip('/')
        host = os.environ.get('KUBERNETES_SERVICE_HOST')
        port = os.environ.get('KUBERNETES_SERVICE_PORT', '443')
        if not host:
            return None
        return f'https://{host}:{port}'

    def available(self):
        """True when this process can actually reach the API server."""
        if self._transport is not None:
            return True
        return bool(self._host() and self._token())

    def _http_request(self, method, path, body=None):
        import requests
        host = self._host()
        token = self._token()
        if not host or not token:
            raise K8sError('Not running inside a cluster: no API host or service account token.')
        verify = self._verify_override if self._verify_override is not None else self._ca_cert()
        headers = {
            'Authorization': f'Bearer {token}',
            'Accept': 'application/json',
        }
        if body is not None:
            headers['Content-Type'] = 'application/json'
        is_log = '/log?' in path
        try:
            response = requests.request(method, f'{host}{path}', headers=headers,
                                        data=json.dumps(body) if body is not None else None,
                                        timeout=min(self.timeout, 5) if is_log else self.timeout,
                                        stream=is_log, verify=verify or True)
        except Exception as exc:
            raise K8sError(f'Kubernetes API request failed: {exc}') from exc
        if is_log and response.status_code == 200:
            try:
                data = response.raw.read(65536, decode_content=True)
                return 200, {'raw': data.decode('utf-8', errors='replace')}
            except Exception as exc:
                raise K8sError('Kubernetes log stream interrupted.') from exc
            finally:
                response.close()
        payload = None
        if response.content:
            try:
                payload = response.json()
            except ValueError:
                payload = {'raw': response.text[:2000]}
        return response.status_code, payload

    def _request(self, method, path, body=None, allow=()):
        """One API call. `allow` lists statuses the caller handles itself.

        `create_job` and `apply_secret` both need to see a 409 rather than have
        it raised: 409 means "this deterministic name already exists", which is
        exactly the case they are written to recover from.
        """
        transport = self._transport or self._http_request
        # A transport may be a plain callable or an object exposing `.request`
        # (the fake used by the tests is the latter, so the seam reads the same
        # way as the real client).
        call = transport.request if hasattr(transport, 'request') else transport
        status, payload = call(method, path, body)
        if status == 404 and 404 not in allow:
            return status, None
        if status >= 300 and status not in allow:
            message = ''
            if isinstance(payload, dict):
                message = payload.get('message') or payload.get('raw') or ''
            raise K8sError(f'Kubernetes API {method} {path} failed ({status}): {message}',
                           status=status)
        return status, payload

    def list_job_pods(self, job_id, attempt, *, namespace):
        from urllib.parse import urlencode
        namespace = namespace or self.namespace()
        selector = ','.join(f'{key}={value}' for key, value in job_labels(job_id, attempt).items())
        _, payload = self._request(
            'GET', f'/api/v1/namespaces/{namespace}/pods?' +
            urlencode({'labelSelector': selector, 'limit': 20}))
        return list((payload or {}).get('items') or [])

    def pod_logs(self, pod_name, container, *, namespace, since_time=None, limit_bytes=LOG_READ_MAX_BYTES):
        """One container's log, at most `limit_bytes` (never more than `LOG_READ_MAX_BYTES`), with RFC 3339 line
        timestamps. Without `since_time` it is the last 200 lines (the first look at a container); with it, the lines
        from that second on, oldest first (SCAN-DETAIL-01: the stream cursor). `since_time` is an RFC 3339 string; the
        API server resolves it to the second, so the first line of the answer may be one the caller already has."""
        from urllib.parse import quote, urlencode
        namespace = namespace or self.namespace()
        limit = max(1, min(int(limit_bytes), LOG_READ_MAX_BYTES))
        query = {'container': container, 'limitBytes': limit, 'timestamps': 'true'}
        if since_time:
            query['sinceTime'] = since_time
        else:
            query['tailLines'] = 200
        path = (f'/api/v1/namespaces/{quote(namespace, safe="")}/pods/'
                f'{quote(pod_name, safe="")}/log?' + urlencode(query))
        _, payload = self._request('GET', path)
        return (payload or {}).get('raw', '')[:limit]

    # -- secrets ----------------------------------------------------------
    def apply_secret(self, name, data, *, namespace=None, labels=None, secret_type='Opaque'):
        """Create or replace a Secret. Values are base64-encoded here. `secret_type` is `Opaque` unless the caller
        needs a typed Secret (MS-07C: `kubernetes.io/dockerconfigjson`). The body is `k8s_job_render.render_secret`'s."""
        namespace = namespace or self.namespace()
        body = render.render_secret(name, data, namespace=namespace, labels=labels, secret_type=secret_type)
        path = f'/api/v1/namespaces/{namespace}/secrets'
        status, _ = self._request('POST', path, body, allow=(409,))
        if status == 409:
            # Already there (a retry of the same attempt): replace it so the
            # credential in the Secret is the one the server just issued.
            self._request('PUT', f'{path}/{name}', body)
        return name

    # -- config maps (DAST-20-E: the repository OpenAPI document of an API scan) -----------------------------------
    def apply_config_map(self, name, data, *, namespace=None, labels=None):
        """Create or replace a ConfigMap of text values (needs `configmaps` create/update in the runner namespace). The
        body is `k8s_job_render.render_config_map`'s."""
        namespace = namespace or self.namespace()
        body = render.render_config_map(name, data, namespace=namespace, labels=labels)
        path = f'/api/v1/namespaces/{namespace}/configmaps'
        status, _ = self._request('POST', path, body, allow=(409,))
        if status == 409:
            # Already there (a retry of the same attempt): replace it with what this attempt dispatches.
            self._request('PUT', f'{path}/{name}', body)
        return name

    def delete_config_map(self, name, *, namespace=None):
        namespace = namespace or self.namespace()
        try:
            self._request('DELETE', f'/api/v1/namespaces/{namespace}/configmaps/{name}')
        except K8sError as exc:
            if exc.status != 404:
                logger.warning('Manual scan: deleting config map %s failed: %s', name, exc)
                return False
        return True

    def delete_secret(self, name, *, namespace=None):
        namespace = namespace or self.namespace()
        try:
            self._request('DELETE', f'/api/v1/namespaces/{namespace}/secrets/{name}')
        except K8sError as exc:
            if exc.status != 404:
                logger.warning('Manual scan: deleting secret %s failed: %s', name, exc)
                return False
        return True

    # -- jobs -------------------------------------------------------------
    def create_job(self, manifest):
        """Submit a Job. Returns ``(job, adopted)``.

        A 409 means the deterministic name already exists, which is exactly the
        situation a lost submit response produces: adopt the Job instead of
        failing the dispatch, because the Job is already doing the work.
        """
        namespace = manifest['metadata'].get('namespace')
        if not namespace:
            raise K8sError(NAMESPACE_NOT_CONFIGURED)
        name = manifest['metadata']['name']
        status, payload = self._request(
            'POST', f'/apis/batch/v1/namespaces/{namespace}/jobs', manifest,
            allow=(409,))
        if status == 409:
            existing = self.get_job(name, namespace=namespace)
            if existing is None:
                raise K8sError(f'Job {namespace}/{name} already exists but cannot be read.')
            return existing, True
        return payload, False

    def get_job(self, name, *, namespace=None):
        namespace = namespace or self.namespace()
        _, payload = self._request('GET', f'/apis/batch/v1/namespaces/{namespace}/jobs/{name}')
        return payload

    def get_cronjob(self, name, *, namespace=None):
        """The CronJob object, or None when it does not exist (404). A 403 raises K8sError(status=403): reading a
        CronJob needs `get` on `cronjobs` in the namespace, which the dispatch Role does not grant by itself."""
        namespace = namespace or self.namespace()
        _, payload = self._request('GET', f'/apis/batch/v1/namespaces/{namespace}/cronjobs/{name}')
        return payload

    def delete_job(self, name, *, namespace=None, foreground=True):
        namespace = namespace or self.namespace()
        path = f'/apis/batch/v1/namespaces/{namespace}/jobs/{name}'
        if foreground:
            path += '?propagationPolicy=Foreground'
        try:
            self._request('DELETE', path)
        except K8sError as exc:
            if exc.status != 404:
                logger.warning('Manual scan: deleting job %s failed: %s', name, exc)
                return False
        return True

    def list_jobs(self, *, namespace=None, label_selector=None):
        namespace = namespace or self.namespace()
        path = f'/apis/batch/v1/namespaces/{namespace}/jobs'
        if label_selector:
            path += f'?labelSelector={label_selector}'
        _, payload = self._request('GET', path)
        return list((payload or {}).get('items') or [])


def job_condition(job_object, condition_type):
    for condition in ((job_object or {}).get('status', {}) or {}).get('conditions', []) or []:
        if condition.get('type') == condition_type:
            return condition
    return None


def job_phase(job_object):
    """A coarse phase for a Job object: pending, running, complete, failed, gone."""
    if not job_object:
        return 'gone'
    status = job_object.get('status') or {}
    if status.get('completionTime') or job_condition(job_object, 'Complete'):
        return 'complete'
    if job_condition(job_object, 'Failed'):
        return 'failed'
    if status.get('active'):
        return 'running'
    return 'pending'
