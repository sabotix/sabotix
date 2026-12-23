"""RUNNER-01 part 4.1: the Kubernetes Job of a scan, rendered from plain values (plan 6.4, "how it runs").

`render_job_manifest(plan, cluster)` turns two plain values into the Job manifest `build_job_manifest` /
`build_dast_job_manifest` submit, byte for byte. `admission_violations` checks a manifest against the runner isolation
rules, and `admission_violations_for(manifest, plan, cluster)` does it with the names the manifest was rendered from.
`render_secret` and `render_config_map` give the bodies `K8sApiClient` writes for an attempt.

**Standard library only.** Nothing here imports the application, Flask or SQLAlchemy, or reads a setting, the
environment, the clock or a database: everything arrives in the arguments. Part 4.2 moves this file into the runner
(`scan-runner/runner_agent/executors/kubernetes/`) as it is; `tests/test_runner_01_render_parity.py` holds the import
rule and the parity with the dashboard's wrappers and the golden manifests.

**The split** (plan 6.4). The dashboard decides *what runs* and hands it over as `plan`
(`k8s_scan_job_service.job_manifest_inputs`); the cluster decides *how it runs* and is described by `cluster`. The
constants below (volume and Secret names, mount paths, labels, entry points, security contexts, fixed resources) are
the Kubernetes half and live here only; `k8s_scan_job_service` imports them back under the same names.

`plan` (a dict of JSON values; every key the renderer reads is listed)::

    kind         'repository' | 'dast'                         (information; the labels carry what admission reads)
    job_id       int
    attempt      int
    timeout      int: activeDeadlineSeconds (the answer's runner_info.timeout)
    labels       {key: value}: the job's own pod labels after the four base labels (network policy selectors:
                 secops.io/kind, secops.io/build-sandbox, secops.io/build-registry, secops.io/nuget-*,
                 secops.io/image-registry), in order
    annotations  {key: value}, in order
    images       {'zap': ref | None, 'build': ref | None}: the pinned ZAP and build sandbox images
    policy       {'feed_credential_secret': name | None}: the frozen feed login Secret (admission only)
    steps        [step, ...] in run order; the `upload-report` step is the pod's main container, every other step an
                 init container
    volumes      [volume, ...] in pod order

    step:   name, command (COMMANDS), image ('runner' | 'zap' | 'build'), args [str] (the uploader's without
            `--callback-base <address>`), env [{name, value}] (absent: no `env`), working_dir (optional),
            user (optional uid: runAsUser and runAsGroup), mounts [{volume, path, sub_path?, read_only?}],
            resources {requests, limits} (every `run-scanner` and `build-sandbox` step, and only those: the other
            steps' are FIXED_RESOURCES)
    volume: {name, type: 'scratch', size_limit: str} | {name, type: 'scratch', size_limit_from: 'workspace' | 'tmp'} |
            {name, type: 'credential', credential: <credential name>, mode: int, items?: [{key, path}]} |
            {name, type: 'provided', source: {kind: 'pvc' | 'configmap' | 'secret', name}, read_only (pvc),
            mode (configmap, secret), items? (secret)} | {name, type: 'file', file: <file name>, mode: int}

`cluster` (a dict of JSON values)::

    namespace, service_account, runner_image, callback_base_url
    workspace_size_limit, tmp_size_limit
    ttl_seconds_after_finished (default POD_TTL_SECONDS_AFTER_FINISHED)
    extra_labels      {key: value}: labels the cluster adds before the plan's own
    proxy_env         [{name, value}]: appended to the `checkout` step's variables
    secret_names      {credential name: Secret name} of the attempt (clone, callback, build-registry, image-registry,
                      registry-ca, dast-login)
    config_map_names  {file name: ConfigMap name} of the attempt (dast-spec)

**Part 4.2a: what is the job's and what is the cluster's.** A value an administrator tunes on the dashboard, or one that
differs per job, is the plan's and travels in the job answer: the scanners' and the build sandbox's requests and
limits (`steps[].resources`), the build volume's size (a literal `size_limit`, the same value as the sandbox's own
`--size-limit` argument), the pod labels and annotations, the volumes with their modes and items. A value that
describes the cluster the runner sits in is the cluster's, from the runner's own configuration: namespace, service
account, runner image, dashboard address, the work directories' sizes, the proxy. The attempt's Secret and ConfigMap
names follow from the job id and the attempt (`attempt_object_names`).

**The job answer** (`docs/runner-protocol.md`). `pod_from_plan(plan)` gives the answer's `pod` field, which carries
what the answer's other fields do not; `plan_from_answer(answer)` gives the plan back from the answer, so
`render_job_manifest(plan_from_answer(answer), dict(cluster, **attempt_object_names(answer)))` is the Job the dashboard
renders for the same attempt, byte for byte (`tests/test_runner_01_k8s_answer.py`). `credential_secret_data` and
`file_config_map_data` give the data of the attempt's Secrets and ConfigMap from the answer.
"""
import base64
import copy
import re

# ---------------------------------------------------------------------------------------------------------------------
# Labels and names
# ---------------------------------------------------------------------------------------------------------------------
#: Labels every runner object carries, so cleanup and adoption are label-based
#: rather than name-guessing.
LABEL_MANAGED_BY = 'app.kubernetes.io/managed-by'
LABEL_COMPONENT = 'app.kubernetes.io/component'
LABEL_JOB_ID = 'secops.io/manual-scan-job'
LABEL_ATTEMPT = 'secops.io/manual-scan-attempt'
MANAGED_BY_VALUE = 'secops-center'
COMPONENT_VALUE = 'scan-runner'
LABEL_KIND = 'secops.io/kind'
#: The pod label a NetworkPolicy overlay selects the image scan by, for a registry on a private address
#: (`image-registry-<profile id>`, never from the name; the policy is the installation's, plan MS-07C K3 a).
LABEL_IMAGE_REGISTRY = 'secops.io/image-registry'
#: Pod labels a NetworkPolicy selects the build pod by (plan section 1.3; the policies are the installation's).
LABEL_BUILD_SANDBOX = 'secops.io/build-sandbox'
LABEL_BUILD_REGISTRY = 'secops.io/build-registry'
#: Pod labels a NetworkPolicy overlay selects the build pod by: one per frozen NuGet profile (by its database id), and
#: nuget.org while it is public for the scan (K4 a; templates 07N-4).
LABEL_NUGET_PUBLIC = 'secops.io/nuget-public'
LABEL_NUGET_FEED_PREFIX = 'secops.io/nuget-feed-'
_NUGET_FEED_LABEL = re.compile(r'secops\.io/nuget-feed-[1-9][0-9]{0,17}')


def job_labels(job_id, attempt, extra=None):
    labels = {
        LABEL_MANAGED_BY: MANAGED_BY_VALUE,
        LABEL_COMPONENT: COMPONENT_VALUE,
        LABEL_JOB_ID: str(job_id),
        LABEL_ATTEMPT: str(attempt),
    }
    if extra:
        labels.update({k: str(v) for k, v in extra.items()})
    return labels


def job_name(job_id, attempt):
    """Deterministic Job name, derived from job id and attempt.

    Determinism is the point: if the submit response is lost, the dispatcher
    can look the name up and adopt the Job it already created instead of
    creating a second one.
    """
    return f'mscan-{int(job_id)}-{int(attempt)}'


def callback_secret_name(job_id, attempt):
    return f'mscan-callback-{int(job_id)}-{int(attempt)}'


def clone_secret_name(job_id, attempt):
    return f'mscan-clone-{int(job_id)}-{int(attempt)}'


def build_registry_secret_name(job_id, attempt):
    """Manual scan 07-2: the attempt's Secret holding the build sandbox's registry credential (plan section 1.4)."""
    return f'secops-build-registry-{int(job_id)}-{int(attempt)}'


def image_registry_secret_name(job_id, attempt):
    """MS-07C: the attempt's Secret holding the image registry login of a Trivy Image scan
    (`secops-image-registry-<job>-<attempt>`)."""
    return f'secops-image-registry-{int(job_id)}-{int(attempt)}'


def registry_ca_secret_name(job_id, attempt):
    """REG-CA-01 part 2: the attempt's Secret holding the CA certificates of the registry profiles the Job uses
    (`secops-registry-ca-<job>-<attempt>`)."""
    return f'secops-registry-ca-{int(job_id)}-{int(attempt)}'


def dast_login_secret_name(job_id, attempt):
    """DAST-20-D: the attempt's Secret holding the scan login (`secops-dast-login-<job>-<attempt>`)."""
    return f'secops-dast-login-{int(job_id)}-{int(attempt)}'


def dast_spec_config_map_name(job_id, attempt):
    """DAST-20-E: the attempt's ConfigMap holding a repository OpenAPI document (`secops-dast-spec-<job>-<attempt>`)."""
    return f'secops-dast-spec-{int(job_id)}-{int(attempt)}'


# ---------------------------------------------------------------------------------------------------------------------
# Containers, volumes and mounts
# ---------------------------------------------------------------------------------------------------------------------
#: Per-scanner argv templates. A list, never a shell string: the repository
#: path, the scope and the report path all come from validated values, and
#: nothing here is ever concatenated into a command line.
SCANNER_CONTAINER_NAMES = {
    'Trivy': 'scanner-trivy',
    'Semgrep': 'scanner-semgrep',
    'OSV-Scanner': 'scanner-osv',
    'Syft': 'scanner-syft',
    'Dependency-Check': 'scanner-depcheck',
    'Trivy Image': 'scanner-trivy-image',
    'Gitleaks': 'scanner-gitleaks',
    'Grype': 'scanner-grype',
    'ZAP': 'scanner-zap',
}
#: The credential volumes every repository Job has (the clone credential) and every Job has (the callback credential).
CLONE_VOLUME_NAME = 'clone-credential'
CALLBACK_VOLUME_NAME = 'callback-credential'
SCANNER_DB_VOLUME_NAME = 'scanner-db'
DEPCHECK_DB_SUBPATH = 'depcheck'
MAVEN_REPOSITORY_SUBPATH = 'maven'
#: K8S-1 4.3: the only directories of the scanner-db claim a scan container may mount (the cluster-side policy
#: `scanner-data-pods` holds the same five). The updater's staging area, lock, older generations and state file stay
#: out of reach of a scan.
SCANNER_DB_SUBPATHS = ('osv', 'trivy/db', 'trivy/java-db', DEPCHECK_DB_SUBPATH, MAVEN_REPOSITORY_SUBPATH)
SEMGREP_RULES_VOLUME_NAME = 'semgrep-rules'
#: Owner and group (fsGroup 65532) read, nothing else; admission holds every Secret volume to it.
SECRET_VOLUME_MAX_MODE = 0o440
#: INT-08 part 4: the feed login's volume (`k8s_scan_job_service` explains it).
FEED_REGISTRY_VOLUME_NAME = 'feed-registry'
FEED_REGISTRY_PATH = '/etc/feed-registry'
FEED_REGISTRY_SECRET_KEY = '.dockerconfigjson'
FEED_REGISTRY_FILE = 'config.json'
FEED_CREDENTIAL_CONTAINERS = ('scanner-trivy',)
FEED_REGISTRY_MOUNT = {'name': FEED_REGISTRY_VOLUME_NAME, 'mountPath': FEED_REGISTRY_PATH, 'readOnly': True}
#: MS-07C: the image registry login's volume (`k8s_scan_job_service` explains it).
IMAGE_REGISTRY_VOLUME_NAME = 'image-registry-credential'
IMAGE_REGISTRY_PATH = '/etc/image-registry'
IMAGE_REGISTRY_SECRET_KEY = '.dockerconfigjson'
IMAGE_REGISTRY_FILE = 'config.json'
IMAGE_REGISTRY_SECRET_TYPE = 'kubernetes.io/dockerconfigjson'
IMAGE_CREDENTIAL_CONTAINERS = ('scanner-trivy-image',)
IMAGE_REGISTRY_MOUNT = {'name': IMAGE_REGISTRY_VOLUME_NAME, 'mountPath': IMAGE_REGISTRY_PATH, 'readOnly': True}
#: REG-CA-01 part 2: the registry CA volume (`k8s_scan_job_service` explains it).
REGISTRY_CA_VOLUME_NAME = 'registry-ca'
REGISTRY_CA_MOUNT_PATH = '/var/run/secrets/secops-registry-ca'
REGISTRY_CA_MOUNT = {'name': REGISTRY_CA_VOLUME_NAME, 'mountPath': REGISTRY_CA_MOUNT_PATH, 'readOnly': True}
#: The containers that may mount the CA volume.
REGISTRY_CA_CONTAINERS = ('build-sandbox', 'scanner-trivy-image')
#: MS-GRYPE-01: the Grype database emptyDir and where the Grype container mounts it.
GRYPE_DB_VOLUME_NAME = 'grype-db'
GRYPE_DB_PATH = '/grype-db'
#: DAST-20-B: the ZAP scanner's name, its tools copy and its work and home emptyDirs.
ZAP_SCANNER = 'ZAP'
RUNNER_TOOLS_CONTAINER = 'runner-tools'
RUNNER_TOOLS_VOLUME = 'runner-tools'
RUNNER_DIR = '/opt/scan-runner'
ZAP_WORK_VOLUME = 'zap-wrk'
ZAP_HOME_VOLUME = 'zap-home'
#: DAST-20-D: the attempt's scan login Secret, mounted read-only into `scanner-zap` only.
DAST_LOGIN_VOLUME = 'dast-login'
DAST_LOGIN_PATH = '/var/run/secrets/secops-dast-login'
DAST_LOGIN_MOUNT = {'name': DAST_LOGIN_VOLUME, 'mountPath': DAST_LOGIN_PATH, 'readOnly': True}
#: DAST-20-E: the attempt's API document ConfigMap, mounted read-only into `scanner-zap` only.
DAST_SPEC_VOLUME = 'dast-spec'
DAST_SPEC_PATH = '/var/run/secops-dast-spec'
DAST_SPEC_MOUNT = {'name': DAST_SPEC_VOLUME, 'mountPath': DAST_SPEC_PATH, 'readOnly': True}
#: DAST-20-E: the init container that seeds `zap-home` from the ZAP image.
ZAP_HOME_SEED_CONTAINER = 'zap-home-seed'
ZAP_HOME_SEED_PATH = '/zap-home-seed'
#: The volumes a ZAP container may mount, and how (admission rule, `_dast_violations`): True is read-only.
ZAP_ALLOWED_MOUNTS = {RUNNER_TOOLS_VOLUME: True, ZAP_WORK_VOLUME: False, ZAP_HOME_VOLUME: False, 'tmp': False,
                      'workspace': False, DAST_LOGIN_VOLUME: True, DAST_SPEC_VOLUME: True}
#: Manual scan 07-2: the build sandbox (`k8s_scan_job_service` explains it).
BUILD_SANDBOX_CONTAINER = 'build-sandbox'
BUILD_VOLUME_NAME = 'build'
BUILD_DEPS_PATH = '/build/deps'
SANDBOX_TMP_VOLUME_NAME = 'sandbox-tmp'
BUILD_REGISTRY_VOLUME_NAME = 'build-registry-credential'
#: MS-07N: the directory of the `build` volume Trivy may see.
BUILD_DEPS_SUBPATH = 'deps'
#: Admission rule 7: `resolve-deps --allow-loopback-http` accepts an http registry on 127.0.0.1 for the sandbox's own tests.
#: The application never passes it, and a manifest that carries it is refused.
SANDBOX_TEST_ONLY_FLAG = '--allow-loopback-http'
#: Admission rule 1: volumes the build sandbox never mounts.
SANDBOX_FORBIDDEN_VOLUMES = (CLONE_VOLUME_NAME, CALLBACK_VOLUME_NAME, SCANNER_DB_VOLUME_NAME,
                             SEMGREP_RULES_VOLUME_NAME, 'tmp', FEED_REGISTRY_VOLUME_NAME, IMAGE_REGISTRY_VOLUME_NAME,
                             GRYPE_DB_VOLUME_NAME)
#: Admission rule 4: the only Secret volumes a runner pod may have (the plan's three, INT-08's feed login and MS-07C's
#: image registry login).
ALLOWED_SECRET_VOLUMES = (CLONE_VOLUME_NAME, CALLBACK_VOLUME_NAME, BUILD_REGISTRY_VOLUME_NAME,
                          FEED_REGISTRY_VOLUME_NAME, IMAGE_REGISTRY_VOLUME_NAME, REGISTRY_CA_VOLUME_NAME,
                          DAST_LOGIN_VOLUME)

#: Entry points the runner image must provide. They are part of the deployment
#: contract: the scanner's exit code and its report are recorded by the agent,
#: not inferred by the platform afterwards.
RUNNER_CHECKOUT_COMMAND = '/opt/scan-runner/checkout'
RUNNER_RUN_SCANNER_COMMAND = '/opt/scan-runner/run-scanner'
RUNNER_UPLOADER_COMMAND = '/opt/scan-runner/upload-report'
#: The sandbox image's entry point (scan-build-sandbox/, part 07-1). Its argument list is the contract of plan
#: section 1.5.
SANDBOX_RESOLVE_COMMAND = '/opt/scan-sandbox/resolve-deps'

#: How long a finished Job -- and therefore its pod, and therefore the only
#: copy of the runner's output -- survives in the cluster. This is the window
#: anything that wants to read those logs has to fit inside; see
#: `scan_runner_service.capture_terminal_job_logs`.
POD_TTL_SECONDS_AFTER_FINISHED = 3600

# -- the plan's words (the job answer's names, `runner_protocol`) -----------------------------------------------------
COMMAND_CHECKOUT = 'checkout'
COMMAND_RUN_SCANNER = 'run-scanner'
COMMAND_UPLOAD_REPORT = 'upload-report'
COMMAND_RUNNER_TOOLS = 'runner-tools'
COMMAND_ZAP_HOME_SEED = 'zap-home-seed'
COMMAND_BUILD_SANDBOX = 'build-sandbox'
COMMANDS = (COMMAND_CHECKOUT, COMMAND_RUN_SCANNER, COMMAND_UPLOAD_REPORT, COMMAND_RUNNER_TOOLS, COMMAND_ZAP_HOME_SEED,
            COMMAND_BUILD_SANDBOX)
IMAGE_RUNNER = 'runner'
IMAGE_ZAP = 'zap'
IMAGE_BUILD = 'build'
CREDENTIAL_CLONE = 'clone'
CREDENTIAL_CALLBACK = 'callback'
CREDENTIAL_IMAGE_REGISTRY = 'image-registry'
CREDENTIAL_REGISTRY_CA = 'registry-ca'
CREDENTIAL_BUILD_REGISTRY = 'build-registry'
CREDENTIAL_DAST_LOGIN = 'dast-login'
FILE_DAST_SPEC = DAST_SPEC_VOLUME
VOLUME_SCRATCH = 'scratch'
VOLUME_CREDENTIAL = 'credential'
VOLUME_PROVIDED = 'provided'
VOLUME_FILE = 'file'
SOURCE_PVC = 'pvc'
SOURCE_CONFIGMAP = 'configmap'
SOURCE_SECRET = 'secret'
#: A scratch volume whose size is a cluster value: the plan names which (`size_limit_from`), the cluster holds it.
#: Part 4.2a: the build volume is not one of them; its size is the plan's literal (the sandbox's `--size-limit`).
SIZE_LIMIT_KEYS = {'workspace': 'workspace_size_limit', 'tmp': 'tmp_size_limit'}
#: The uploader's first argument pair, written from the cluster's callback address (the plan never carries it).
UPLOAD_CALLBACK_FLAG = '--callback-base'

#: Each step command's entry point, by the image it runs in.
ENTRYPOINTS = {
    (COMMAND_CHECKOUT, IMAGE_RUNNER): (RUNNER_CHECKOUT_COMMAND,),
    (COMMAND_RUN_SCANNER, IMAGE_RUNNER): (RUNNER_RUN_SCANNER_COMMAND,),
    # DAST-20-B: run-scanner from the read-only `runner-tools` copy, run by the ZAP image's own Python.
    (COMMAND_RUN_SCANNER, IMAGE_ZAP): ('/usr/bin/python3', '-I', f'{RUNNER_DIR}/runner.py', 'run-scanner'),
    (COMMAND_UPLOAD_REPORT, IMAGE_RUNNER): (RUNNER_UPLOADER_COMMAND,),
    (COMMAND_RUNNER_TOOLS, IMAGE_RUNNER): ('/bin/cp',),
    (COMMAND_ZAP_HOME_SEED, IMAGE_ZAP): ('/bin/cp',),
    (COMMAND_BUILD_SANDBOX, IMAGE_BUILD): (SANDBOX_RESOLVE_COMMAND,),
}
#: The requests and limits of the steps that have no setting of their own. A scanner's and the build sandbox's are the
#: plan's (`steps[].resources`, the dashboard's MANUAL_SCAN_RESOURCES__* settings).
FIXED_RESOURCES = {
    COMMAND_CHECKOUT: {'requests': {'cpu': '100m', 'memory': '256Mi'}, 'limits': {'cpu': '1', 'memory': '1Gi'}},
    COMMAND_UPLOAD_REPORT: {'requests': {'cpu': '50m', 'memory': '128Mi'}, 'limits': {'cpu': '500m', 'memory': '512Mi'}},
    COMMAND_RUNNER_TOOLS: {'requests': {'cpu': '10m', 'memory': '16Mi'}, 'limits': {'cpu': '100m', 'memory': '64Mi'}},
    COMMAND_ZAP_HOME_SEED: {'requests': {'cpu': '10m', 'memory': '16Mi'}, 'limits': {'cpu': '200m', 'memory': '64Mi'}},
}
#: The steps whose requests and limits the plan carries (`steps[].resources`).
TUNED_RESOURCE_COMMANDS = (COMMAND_RUN_SCANNER, COMMAND_BUILD_SANDBOX)

_PINNED_IMAGE = re.compile(r'[^\s@]+@sha256:[0-9a-fA-F]{64}')
_MOUNT_KEYS = ('name', 'mountPath', 'subPath', 'readOnly')


class RenderError(ValueError):
    """The plan or the cluster value lacks something the manifest needs, or names something it does not know: a code
    defect, never a refusal of the scan (fail closed: nothing is submitted)."""


def build_image_pinned(value) -> bool:
    """Whether an image value is one immutable reference (`<image>@sha256:<64 hex>`); `manual_scan_service`'s rule."""
    return bool(_PINNED_IMAGE.fullmatch(str(value or '').strip()))


def _hardened_security_context():
    """The container-level restrictions the admission policy expects."""
    return {
        'allowPrivilegeEscalation': False,
        'privileged': False,
        'readOnlyRootFilesystem': True,
        'runAsNonRoot': True,
        'runAsUser': 65532,
        'runAsGroup': 65532,
        'capabilities': {'drop': ['ALL']},
        'seccompProfile': {'type': 'RuntimeDefault'},
    }


def _pod_security_context():
    return {
        'runAsNonRoot': True,
        'runAsUser': 65532,
        'runAsGroup': 65532,
        'fsGroup': 65532,
        'seccompProfile': {'type': 'RuntimeDefault'},
    }


# ---------------------------------------------------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------------------------------------------------
def mount_to_plan(mount):
    """A Kubernetes volume mount as the plan's mount (`{volume, path, sub_path?, read_only?}`); the inverse of
    `render_mount`, key for key, so a mount survives the round trip unchanged."""
    unknown = set(mount) - set(_MOUNT_KEYS)
    if unknown:
        raise RenderError(f'mount of {mount.get("name")!r} has keys the plan cannot carry: {sorted(unknown)}')
    out = {'volume': mount['name'], 'path': mount['mountPath']}
    if 'subPath' in mount:
        out['sub_path'] = mount['subPath']
    if 'readOnly' in mount:
        out['read_only'] = mount['readOnly']
    return out


def render_mount(mount):
    """The plan's mount as a Kubernetes volume mount (`readOnly` and `subPath` only when the plan names them)."""
    out = {'name': mount['volume'], 'mountPath': mount['path']}
    if 'sub_path' in mount:
        out['subPath'] = mount['sub_path']
    if 'read_only' in mount:
        out['readOnly'] = mount['read_only']
    return out


def _copy_resources(resources):
    return {kind: dict(values) for kind, values in resources.items()}


def render_container(step, *, images, resources=None, callback_base_url=None, proxy_env=()):
    """One step as a container: its image by role (`images`: 'runner', 'zap', 'build'), the entry point of its command,
    the hardened context (with the step's own user, when it names one), its requests and limits (`resources` for a
    scanner or the build sandbox, a fixed value otherwise), its working directory, mounts and plain variables. The
    uploader's arguments start with `--callback-base <callback_base_url>`; the checkout's variables end with
    `proxy_env`."""
    try:
        name = step['name']
        command = step['command']
        role = step['image']
        entrypoint = ENTRYPOINTS.get((command, role))
        if entrypoint is None:
            raise RenderError(f'step {name!r}: command {command!r} has no entry point in image {role!r}')
        image = images.get(role)
        if image is None:
            raise RenderError(f'step {name!r}: no {role!r} image')
        args = list(step['args'])
        if command == COMMAND_UPLOAD_REPORT:
            if callback_base_url is None:
                raise RenderError(f'step {name!r}: no callback address')
            args = [UPLOAD_CALLBACK_FLAG, str(callback_base_url).rstrip('/')] + args
        if resources is None:
            if command in TUNED_RESOURCE_COMMANDS:
                raise RenderError(f'step {name!r}: no requests and limits')
            resources = FIXED_RESOURCES[command]
        context = _hardened_security_context()
        if step.get('user') is not None:
            context = dict(context, runAsUser=int(step['user']), runAsGroup=int(step['user']))
        container = {
            'name': name,
            'image': image,
            'command': list(entrypoint),
            'args': args,
            'securityContext': context,
            'resources': _copy_resources(resources),
        }
        if step.get('working_dir') is not None:
            container['workingDir'] = step['working_dir']
        container['volumeMounts'] = [render_mount(mount) for mount in step['mounts']]
        env = step.get('env')
        if command == COMMAND_CHECKOUT and proxy_env:
            env = list(env or []) + list(proxy_env)
        if env is not None:
            container['env'] = [{'name': item['name'], 'value': item['value']} for item in env]
        return container
    except KeyError as exc:
        raise RenderError(f'step {step.get("name")!r} lacks {exc}') from None


def _secret_source(secret_name, volume):
    source = {'secretName': secret_name}
    if volume.get('items'):
        source['items'] = [{'key': item['key'], 'path': item['path']} for item in volume['items']]
    source['defaultMode'] = int(volume['mode'])
    return source


def render_volume(volume, cluster):
    """One plan volume as a pod volume: a scratch emptyDir (its size a literal or a cluster value), an attempt
    credential (the Secret the cluster names for it), a provided claim, ConfigMap or Secret (the name the plan froze),
    or an attempt file (the ConfigMap the cluster names for it)."""
    try:
        name = volume['name']
        kind = volume['type']
        if kind == VOLUME_SCRATCH:
            if 'size_limit' in volume:
                size = volume['size_limit']
            else:
                size = cluster[SIZE_LIMIT_KEYS[volume['size_limit_from']]]
            if size in (None, ''):
                raise RenderError(f'volume {name!r}: no size limit')
            return {'name': name, 'emptyDir': {'sizeLimit': str(size)}}
        if kind == VOLUME_CREDENTIAL:
            secret_name = (cluster.get('secret_names') or {})[volume['credential']]
            return {'name': name, 'secret': _secret_source(secret_name, volume)}
        if kind == VOLUME_PROVIDED:
            source = volume['source']
            if source['kind'] == SOURCE_PVC:
                return {'name': name, 'persistentVolumeClaim': {'claimName': source['name'],
                                                                'readOnly': volume['read_only']}}
            if source['kind'] == SOURCE_CONFIGMAP:
                return {'name': name, 'configMap': {'name': source['name'], 'defaultMode': int(volume['mode'])}}
            if source['kind'] == SOURCE_SECRET:
                return {'name': name, 'secret': _secret_source(source['name'], volume)}
            raise RenderError(f'volume {name!r}: unknown source kind {source["kind"]!r}')
        if kind == VOLUME_FILE:
            config_map = (cluster.get('config_map_names') or {})[volume['file']]
            return {'name': name, 'configMap': {'name': config_map, 'defaultMode': int(volume['mode'])}}
        raise RenderError(f'volume {name!r}: unknown type {kind!r}')
    except KeyError as exc:
        raise RenderError(f'volume {volume.get("name")!r} lacks {exc}') from None


def render_job_manifest(plan, cluster):
    """The Kubernetes Job of one attempt of one scan, from the plan (what runs) and the cluster value (how it runs).

    Pure: the same two values always give the same manifest, and nothing else is read. That is what makes "adopt the
    existing Job" possible after a lost submit response, and what lets the runner render the dashboard's Job.
    """
    try:
        job_id = plan['job_id']
        attempt = plan['attempt']
        extra = dict(cluster.get('extra_labels') or {})
        extra.update(plan.get('labels') or {})
        labels = job_labels(job_id, attempt, extra)
        plan_images = plan.get('images') or {}
        images = {IMAGE_RUNNER: cluster['runner_image'], IMAGE_ZAP: plan_images.get(IMAGE_ZAP),
                  IMAGE_BUILD: plan_images.get(IMAGE_BUILD)}
        init_containers, containers = [], []
        for step in plan['steps']:
            resources = step.get('resources') if step['command'] in TUNED_RESOURCE_COMMANDS else None
            container = render_container(step, images=images, resources=resources,
                                         callback_base_url=cluster.get('callback_base_url'),
                                         proxy_env=cluster.get('proxy_env') or ())
            (containers if step['command'] == COMMAND_UPLOAD_REPORT else init_containers).append(container)
        if len(containers) != 1:
            raise RenderError('a Job has exactly one upload-report step, its main container')
        volumes = [render_volume(volume, cluster) for volume in plan['volumes']]
        spec = {
            'backoffLimit': 0,
            'activeDeadlineSeconds': int(plan['timeout']),
            'ttlSecondsAfterFinished': int(cluster.get('ttl_seconds_after_finished', POD_TTL_SECONDS_AFTER_FINISHED)),
            'template': {
                'metadata': {
                    'labels': labels,
                    'annotations': dict(plan.get('annotations') or {}),
                },
                'spec': {
                    'restartPolicy': 'Never',
                    # The runner needs no Kubernetes API access at all: it is told
                    # everything it needs, and it talks to the callback over HTTP.
                    'automountServiceAccountToken': False,
                    'enableServiceLinks': False,
                    'serviceAccountName': cluster['service_account'],
                    'securityContext': _pod_security_context(),
                    'initContainers': init_containers,
                    'containers': containers,
                    'volumes': volumes,
                },
            },
        }
        return {
            'apiVersion': 'batch/v1',
            'kind': 'Job',
            'metadata': {
                'name': job_name(job_id, attempt),
                'namespace': cluster['namespace'],
                'labels': labels,
            },
            'spec': spec,
        }
    except KeyError as exc:
        raise RenderError(f'the plan or the cluster value lacks {exc}') from None


def render_secret(name, data, *, namespace, labels=None, secret_type='Opaque'):
    """The body of an attempt Secret: the values base64-encoded, `Opaque` unless the caller needs a typed Secret
    (MS-07C: `kubernetes.io/dockerconfigjson`)."""
    return {
        'apiVersion': 'v1',
        'kind': 'Secret',
        'metadata': {'name': name, 'namespace': namespace,
                     'labels': labels or {}},
        'type': secret_type,
        'data': {key: base64.b64encode(str(value).encode()).decode()
                 for key, value in (data or {}).items()},
    }


def render_config_map(name, data, *, namespace, labels=None):
    """The body of an attempt ConfigMap of text values (DAST-20-E: the repository OpenAPI document of an API scan)."""
    return {
        'apiVersion': 'v1',
        'kind': 'ConfigMap',
        'metadata': {'name': name, 'namespace': namespace, 'labels': labels or {}},
        'data': {key: str(value) for key, value in (data or {}).items()},
    }


# ---------------------------------------------------------------------------------------------------------------------
# The job answer (part 4.2a): the plan in, the plan out
# ---------------------------------------------------------------------------------------------------------------------
# The answer's field names, as `services/runner_protocol.py` and `scan-runner/runner_agent/protocol.py` name them (this
# file imports neither, so it moves into the runner unchanged; `tests/test_runner_01_k8s_answer.py` holds them equal).
ANSWER_ID = 'id'
ANSWER_ATTEMPT = 'attempt'
ANSWER_JOB_INFO = 'job_info'
ANSWER_JOB_INFO_KIND = 'kind'
ANSWER_RUNNER_INFO = 'runner_info'
ANSWER_TIMEOUT = 'timeout'
ANSWER_STEPS = 'steps'
ANSWER_CREDENTIALS = 'credentials'
ANSWER_FILES = 'files'
ANSWER_IMAGES = 'images'
ANSWER_STEP_NAME = 'name'
ANSWER_STEP_COMMAND = 'command'
ANSWER_STEP_IMAGE = 'image'
ANSWER_STEP_ARGS = 'args'
ANSWER_STEP_WORKING_DIR = 'working_dir'
ANSWER_STEP_USER = 'user'
ANSWER_CREDENTIAL_NAME = 'name'
ANSWER_CREDENTIAL_FILES = 'files'
ANSWER_FILE_NAME = 'name'
ANSWER_FILE_FILES = 'files'
#: The answer's `pod` field and its keys. `pod.volumes` and `pod.steps[].mounts` are in this module's plan words (the
#: module docstring), `pod.steps[].env` a list of `{name, value}`, `pod.steps[].resources` `{requests, limits}`.
ANSWER_POD = 'pod'
POD_LABELS = 'labels'
POD_ANNOTATIONS = 'annotations'
POD_VOLUMES = 'volumes'
POD_STEPS = 'steps'
POD_FEED_CREDENTIAL_SECRET = 'feed_credential_secret'
POD_STEP_NAME = 'name'
POD_STEP_MOUNTS = 'mounts'
POD_STEP_ENV = 'env'
POD_STEP_RESOURCES = 'resources'

#: The type of an attempt Secret, by credential (MS-07C: the image registry login is a Docker config Secret); every
#: other credential's Secret is `Opaque`. A fact of how Kubernetes holds it, so the answer does not carry it.
CREDENTIAL_SECRET_TYPES = {CREDENTIAL_IMAGE_REGISTRY: IMAGE_REGISTRY_SECRET_TYPE}
#: The attempt's Secret and ConfigMap names (the ones `scan_runner_service._submit` writes), by credential and file.
ATTEMPT_SECRET_NAMES = {
    CREDENTIAL_CLONE: clone_secret_name,
    CREDENTIAL_CALLBACK: callback_secret_name,
    CREDENTIAL_IMAGE_REGISTRY: image_registry_secret_name,
    CREDENTIAL_REGISTRY_CA: registry_ca_secret_name,
    CREDENTIAL_BUILD_REGISTRY: build_registry_secret_name,
    CREDENTIAL_DAST_LOGIN: dast_login_secret_name,
}
ATTEMPT_CONFIG_MAP_NAMES = {FILE_DAST_SPEC: dast_spec_config_map_name}


def _env_list(env):
    return [{'name': item['name'], 'value': item['value']} for item in env]


def pod_from_plan(plan):
    """The job answer's `pod` for this plan: what the answer's other fields do not carry and the Job needs. The pod
    labels after the four base labels and the annotations, in order; the volumes in pod order, as the plan names them
    (sizes, credential and file names, modes, `items`, provided sources); per step, in the order of `steps`, its mounts
    as the plan names them (credential and file mounts included, `read_only` only where the plan has it), its variables
    as an ordered list (absent when the step has none) and its requests and limits (`run-scanner` and `build-sandbox`
    only); and the feed login Secret the job froze, mounted or not (admission refuses any other volume that names it).
    No value here is a secret: the credentials' content is in `credentials` only."""
    try:
        steps = []
        for step in plan['steps']:
            entry = {POD_STEP_NAME: step['name'], POD_STEP_MOUNTS: [dict(mount) for mount in step['mounts']]}
            if step.get('env') is not None:
                entry[POD_STEP_ENV] = _env_list(step['env'])
            if step.get('resources') is not None:
                entry[POD_STEP_RESOURCES] = _copy_resources(step['resources'])
            steps.append(entry)
        return {
            POD_LABELS: dict(plan.get('labels') or {}),
            POD_ANNOTATIONS: dict(plan.get('annotations') or {}),
            POD_VOLUMES: copy.deepcopy(list(plan['volumes'])),
            POD_STEPS: steps,
            POD_FEED_CREDENTIAL_SECRET: (plan.get('policy') or {}).get('feed_credential_secret'),
        }
    except KeyError as exc:
        raise RenderError(f'the plan lacks {exc}') from None


def plan_from_answer(answer):
    """The plan of `render_job_manifest` from a job answer (a dict of JSON values, as the runner parsed it): `pod`
    (`pod_from_plan`) joined with the answer's own fields: the job id and attempt, the timeout
    (`runner_info.timeout`), `job_info.kind`, the ZAP and build images (`images`) and, per step, its name, command,
    image, arguments, working directory and user (`steps`). The two step lists must name the same steps in the same
    order. Reads nothing else; `RenderError` for an answer without `pod` or with a part it cannot read (fail closed:
    nothing is created)."""
    try:
        pod = answer.get(ANSWER_POD)
        if not isinstance(pod, dict):
            raise RenderError('the job answer has no pod')
        generic, extra = list(answer[ANSWER_STEPS]), list(pod[POD_STEPS])
        if [step[ANSWER_STEP_NAME] for step in generic] != [step[POD_STEP_NAME] for step in extra]:
            raise RenderError('the steps of the job answer and of its pod differ')
        steps = []
        for step, more in zip(generic, extra):
            out = {'name': step[ANSWER_STEP_NAME], 'command': step[ANSWER_STEP_COMMAND],
                   'image': step[ANSWER_STEP_IMAGE], 'args': [str(arg) for arg in step[ANSWER_STEP_ARGS]]}
            if step.get(ANSWER_STEP_WORKING_DIR) is not None:
                out['working_dir'] = step[ANSWER_STEP_WORKING_DIR]
            if step.get(ANSWER_STEP_USER) is not None:
                out['user'] = int(step[ANSWER_STEP_USER])
            out['mounts'] = [dict(mount) for mount in more[POD_STEP_MOUNTS]]
            if more.get(POD_STEP_ENV) is not None:
                out['env'] = _env_list(more[POD_STEP_ENV])
            if more.get(POD_STEP_RESOURCES) is not None:
                out['resources'] = _copy_resources(more[POD_STEP_RESOURCES])
            steps.append(out)
        images = answer.get(ANSWER_IMAGES) or {}
        return {
            'kind': (answer.get(ANSWER_JOB_INFO) or {}).get(ANSWER_JOB_INFO_KIND),
            'job_id': int(answer[ANSWER_ID]),
            'attempt': int(answer[ANSWER_ATTEMPT]),
            'timeout': int(answer[ANSWER_RUNNER_INFO][ANSWER_TIMEOUT]),
            'labels': dict(pod.get(POD_LABELS) or {}),
            'annotations': dict(pod.get(POD_ANNOTATIONS) or {}),
            'images': {IMAGE_ZAP: images.get(IMAGE_ZAP), IMAGE_BUILD: images.get(IMAGE_BUILD)},
            'policy': {'feed_credential_secret': pod.get(POD_FEED_CREDENTIAL_SECRET)},
            'steps': steps,
            'volumes': copy.deepcopy(list(pod[POD_VOLUMES])),
        }
    except RenderError:
        raise
    except KeyError as exc:
        raise RenderError(f'the job answer lacks {exc}') from None
    except (TypeError, ValueError, AttributeError) as exc:
        # The type only: a value of the answer is not repeated into a message.
        raise RenderError(f'the job answer cannot be read as a plan ({type(exc).__name__})') from None


def _pod_volumes(answer, kind):
    pod = answer.get(ANSWER_POD)
    if not isinstance(pod, dict):
        raise RenderError('the job answer has no pod')
    return [volume for volume in pod.get(POD_VOLUMES) or [] if volume.get('type') == kind]


def attempt_object_names(answer):
    """`{'secret_names': {credential: Secret name}, 'config_map_names': {file: ConfigMap name}}` of the attempt, for
    every credential and file volume of the answer's pod: the names `scan_runner_service._submit` gives them (derived
    from the job id and the attempt), so `dict(cluster, **attempt_object_names(answer))` is the cluster value of the
    attempt. `RenderError` for a credential or file this module has no name for."""
    try:
        job_id, attempt = int(answer[ANSWER_ID]), int(answer[ANSWER_ATTEMPT])
    except (KeyError, TypeError, ValueError):
        raise RenderError('the job answer has no job id or attempt') from None
    secret_names, config_map_names = {}, {}
    for volume in _pod_volumes(answer, VOLUME_CREDENTIAL):
        name_for = ATTEMPT_SECRET_NAMES.get(volume.get('credential'))
        if name_for is None:
            raise RenderError(f'volume {volume.get("name")!r}: no Secret name for credential '
                              f'{volume.get("credential")!r}')
        secret_names[volume['credential']] = name_for(job_id, attempt)
    for volume in _pod_volumes(answer, VOLUME_FILE):
        name_for = ATTEMPT_CONFIG_MAP_NAMES.get(volume.get('file'))
        if name_for is None:
            raise RenderError(f'volume {volume.get("name")!r}: no ConfigMap name for file {volume.get("file")!r}')
        config_map_names[volume['file']] = name_for(job_id, attempt)
    return {'secret_names': secret_names, 'config_map_names': config_map_names}


def credential_secret_type(credential):
    """The type of the attempt Secret of a credential (`CREDENTIAL_SECRET_TYPES`, else `Opaque`)."""
    return CREDENTIAL_SECRET_TYPES.get(credential, 'Opaque')


def credential_secret_data(answer):
    """`{credential: Secret data}` for every credential volume of the answer's pod, keyed as the volume's `items` name
    them (the answer's `credentials[].files` are keyed by the file the step reads, `items[].path`; this gives each its
    Secret key back, `items[].key`). A volume without `items` takes the files as they are. A credential volume the
    answer carries no files for (a Secret no step mounts: the clone credential of a Job without a checkout) gets an
    empty Secret, so the pod's volume has its Secret and no value goes where nothing reads it. Holds secrets: log,
    store or show none of it."""
    carried = {}
    for credential in answer.get(ANSWER_CREDENTIALS) or []:
        carried[credential[ANSWER_CREDENTIAL_NAME]] = dict(credential.get(ANSWER_CREDENTIAL_FILES) or {})
    out = {}
    for volume in _pod_volumes(answer, VOLUME_CREDENTIAL):
        files = carried.get(volume['credential'], {})
        items = volume.get('items')
        if items:
            out[volume['credential']] = {item['key']: files[item['path']] for item in items if item['path'] in files}
        else:
            out[volume['credential']] = dict(files)
    return out


def file_config_map_data(answer):
    """`{file: ConfigMap data}` for every file volume of the answer's pod, from the answer's `files` (matched by the
    volume's name). `RenderError` when the answer carries no content for one (the pod could not start)."""
    carried = {entry[ANSWER_FILE_NAME]: dict(entry.get(ANSWER_FILE_FILES) or {})
               for entry in answer.get(ANSWER_FILES) or []}
    out = {}
    for volume in _pod_volumes(answer, VOLUME_FILE):
        if volume['name'] not in carried:
            raise RenderError(f'volume {volume["name"]!r}: the job answer carries no content for it')
        out[volume['file']] = carried[volume['name']]
    return out


# ---------------------------------------------------------------------------------------------------------------------
# Admission
# ---------------------------------------------------------------------------------------------------------------------
def admission_violations_for(manifest, plan, cluster):
    """`admission_violations` with the names the manifest was rendered from: the frozen feed login (`plan.policy`),
    the build sandbox and ZAP images (`plan.images`), and the attempt's Secrets and ConfigMap (`cluster.secret_names`,
    `cluster.config_map_names`). One derivation for the Job and its check."""
    secret_names = cluster.get('secret_names') or {}
    config_map_names = cluster.get('config_map_names') or {}
    images = plan.get('images') or {}
    return admission_violations(
        manifest,
        feed_credential_secret=(plan.get('policy') or {}).get('feed_credential_secret'),
        build_image=images.get(IMAGE_BUILD),
        build_registry_secret=secret_names.get(CREDENTIAL_BUILD_REGISTRY),
        image_registry_secret=secret_names.get(CREDENTIAL_IMAGE_REGISTRY),
        registry_ca_secret=secret_names.get(CREDENTIAL_REGISTRY_CA),
        zap_image_ref=images.get(IMAGE_ZAP),
        dast_login_secret=secret_names.get(CREDENTIAL_DAST_LOGIN),
        dast_spec_config_map=config_map_names.get(FILE_DAST_SPEC))


def _dast_spec_violations(pod_spec, containers, labels, dast_spec_config_map=None):
    """DAST-20-E: the repository OpenAPI document's ConfigMap. `dast_spec_config_map` is the attempt's ConfigMap name
    (None: the scan has none). Exactly that ConfigMap, as the volume DAST_SPEC_VOLUME (the whole ConfigMap), in a DAST
    pod, mounted read-only at DAST_SPEC_PATH in `scanner-zap` and in no other container; that ConfigMap under no other
    volume name; without one the volume does not exist."""
    violations = []
    zap_name = SCANNER_CONTAINER_NAMES[ZAP_SCANNER]
    dast = labels.get(LABEL_KIND) == 'dast'
    expected = str(dast_spec_config_map or '').strip()
    volumes = {volume.get('name'): volume for volume in pod_spec.get('volumes') or []}
    for name, volume in volumes.items():
        source = volume.get('configMap') if isinstance(volume.get('configMap'), dict) else None
        if name == DAST_SPEC_VOLUME:
            if source is None or not expected or source.get('name') != expected or source.get('items') or not dast:
                violations.append(f"volume {name}: must be the attempt's API document ConfigMap, in a DAST pod")
        elif expected and source is not None and source.get('name') == expected:
            violations.append(f'volume {name}: the API document ConfigMap may only be the {DAST_SPEC_VOLUME} volume')
    if expected and DAST_SPEC_VOLUME not in volumes:
        violations.append(f'a DAST pod with a repository API document has the {DAST_SPEC_VOLUME} volume')
    for container in containers:
        name = container.get('name', '<unnamed>')
        for mount in container.get('volumeMounts') or []:
            if mount.get('name') != DAST_SPEC_VOLUME:
                continue
            if name != zap_name:
                violations.append(f'{name}: the API document may only be mounted in {zap_name}')
            elif mount != DAST_SPEC_MOUNT:
                violations.append(f'{name}: the API document must be mounted read-only at {DAST_SPEC_PATH}')
    return violations


def _zap_home_seed_violations(containers, labels, zap_image_ref):
    """DAST-20-E: the `zap-home-seed` init container exists only in a DAST pod, at most once, runs the configured ZAP
    image as a non-root user of its own, mounts only `zap-home` (at ZAP_HOME_SEED_PATH) and takes no variable from a
    reference."""
    violations = []
    seeds = [c for c in containers if c.get('name') == ZAP_HOME_SEED_CONTAINER]
    if not seeds:
        return violations
    if labels.get(LABEL_KIND) != 'dast':
        violations.append(f'{ZAP_HOME_SEED_CONTAINER}: runs only in a pod labelled {LABEL_KIND}=dast')
    if len(seeds) > 1:
        violations.append(f'a DAST pod runs at most one {ZAP_HOME_SEED_CONTAINER} container')
    for container in seeds:
        context = container.get('securityContext') or {}
        if context.get('runAsNonRoot') is not True or context.get('runAsUser') in (None, 0):
            violations.append(f'{ZAP_HOME_SEED_CONTAINER}: must run as a non-root user of its own')
        if zap_image_ref and container.get('image') != zap_image_ref:
            violations.append(f'{ZAP_HOME_SEED_CONTAINER}: image is not the configured ZAP image')
        mounts = container.get('volumeMounts') or []
        if mounts != [{'name': ZAP_HOME_VOLUME, 'mountPath': ZAP_HOME_SEED_PATH}]:
            violations.append(f'{ZAP_HOME_SEED_CONTAINER}: mounts only {ZAP_HOME_VOLUME} at {ZAP_HOME_SEED_PATH}')
        if container.get('envFrom') or any(env.get('valueFrom') for env in container.get('env') or []):
            violations.append(f'{ZAP_HOME_SEED_CONTAINER}: no variable from a reference')
    return violations


def _dast_violations(pod_spec, containers, labels, zap_image_ref, dast_login_secret=None):
    """DAST-20-B: the rules of a DAST Job, on top of every Job's (fail closed):

    1. A pod with a ZAP container is a DAST pod (`secops.io/kind: dast`) and the other way round; a DAST pod has no
       checkout container and no `clone-credential` volume.
    2. The ZAP container mounts only `runner-tools` (read-only), `zap-wrk`, `zap-home`, `tmp` and `workspace`: no Secret
       of any kind and no variable taken from a reference; its image is the configured ZAP image when one is given.
    3. `runner-tools` is an emptyDir, written only by the `runner-tools` init container and read-only everywhere else.
    4. DAST-20-D: `dast_login_secret` is the name of the attempt's scan login Secret (None: the scan has no login). The
       one exception to rule 2: exactly that Secret, as the volume DAST_LOGIN_VOLUME (whole Secret, no items), mounted
       read-only at DAST_LOGIN_PATH in `scanner-zap` and in no other container. Without a login the volume does not
       exist; any other Secret in `scanner-zap` stays refused, and the uploader keeps only its callback Secret.
    """
    violations = []
    zap_name = SCANNER_CONTAINER_NAMES[ZAP_SCANNER]
    zap_containers = [c for c in containers if c.get('name') == zap_name]
    dast = labels.get(LABEL_KIND) == 'dast'
    volumes = {volume.get('name'): volume for volume in pod_spec.get('volumes') or []}
    login_secret = str(dast_login_secret or '').strip()
    # 4: the login volume itself, and that Secret under no other volume name
    for name, volume in volumes.items():
        source = volume.get('secret') if isinstance(volume.get('secret'), dict) else None
        if name == DAST_LOGIN_VOLUME:
            if (source is None or not login_secret or source.get('secretName') != login_secret
                    or source.get('items') or not dast):
                violations.append(f"volume {name}: must be the attempt's DAST login Secret, in a DAST pod")
        elif login_secret and source is not None and source.get('secretName') == login_secret:
            violations.append(f'volume {name}: the DAST login Secret may only be the {DAST_LOGIN_VOLUME} volume')
    if login_secret and DAST_LOGIN_VOLUME not in volumes:
        violations.append(f'a DAST pod with a scan login has the {DAST_LOGIN_VOLUME} volume')
    for container in containers:
        name = container.get('name', '<unnamed>')
        for mount in container.get('volumeMounts') or []:
            if mount.get('name') != DAST_LOGIN_VOLUME:
                continue
            if name != zap_name:
                violations.append(f'{name}: the DAST login may only be mounted in {zap_name}')
            elif mount != DAST_LOGIN_MOUNT:
                violations.append(f'{name}: the DAST login must be mounted read-only at {DAST_LOGIN_PATH}')
    if not zap_containers and not dast and RUNNER_TOOLS_VOLUME not in volumes:
        return violations
    if zap_containers and not dast:
        violations.append(f'{zap_name}: a ZAP container runs only in a pod labelled {LABEL_KIND}=dast')
    if dast and len(zap_containers) != 1:
        violations.append(f'a DAST pod runs exactly one {zap_name} container')
    if dast and any(c.get('name') == 'checkout' for c in containers):
        violations.append('a DAST pod has no checkout container')
    if dast and 'clone-credential' in volumes:
        violations.append('a DAST pod has no clone-credential volume')
    tools = volumes.get(RUNNER_TOOLS_VOLUME)
    if tools is not None and 'emptyDir' not in tools:
        violations.append(f'volume {RUNNER_TOOLS_VOLUME}: must be an emptyDir')
    for container in containers:
        name = container.get('name', '<unnamed>')
        for mount in container.get('volumeMounts') or []:
            if (mount.get('name') == RUNNER_TOOLS_VOLUME and name != RUNNER_TOOLS_CONTAINER
                    and mount.get('readOnly') is not True):
                violations.append(f'{name}: volume {RUNNER_TOOLS_VOLUME} must be mounted read-only')
    for container in zap_containers:
        context = container.get('securityContext') or {}
        if context.get('runAsNonRoot') is not True or context.get('runAsUser') in (None, 0):
            # Its own user (uid 1000) overrides the pod's, so it says non-root itself, as the cluster policy asks.
            violations.append(f'{zap_name}: must run as a non-root user of its own')
        if zap_image_ref and container.get('image') != zap_image_ref:
            violations.append(f'{zap_name}: image is not the configured ZAP image')
        for mount in container.get('volumeMounts') or []:
            volume = mount.get('name')
            if volume not in ZAP_ALLOWED_MOUNTS:
                violations.append(f'{zap_name}: volume {volume} may not be mounted')
            elif ZAP_ALLOWED_MOUNTS[volume] and mount.get('readOnly') is not True:
                violations.append(f'{zap_name}: volume {volume} must be mounted read-only')
            if 'secret' in (volumes.get(volume) or {}) and not (volume == DAST_LOGIN_VOLUME and login_secret):
                violations.append(f'{zap_name}: no Secret may be mounted')
        if container.get('envFrom'):
            violations.append(f'{zap_name}: no envFrom')
        for env in container.get('env') or []:
            if env.get('valueFrom'):
                violations.append(f'{zap_name}: no variable from a reference')
    return violations


def admission_violations(manifest, feed_credential_secret=None, build_image=None, build_registry_secret=None,
                         image_registry_secret=None, registry_ca_secret=None, zap_image_ref=None,
                         dast_login_secret=None, dast_spec_config_map=None):
    """Check a manifest against the runner isolation rules before submitting it.

    `feed_credential_secret` is the one Secret the job froze for Trivy's feed login (INT-08 part 4, K7 a). It may
    reach the Pod only as the volume FEED_REGISTRY_VOLUME_NAME (that Secret, only its `.dockerconfigjson` key as
    `config.json`), mounted read-only at FEED_REGISTRY_PATH in FEED_CREDENTIAL_CONTAINERS (the filesystem Trivy
    container, never the image scan). No environment variable may name any Secret, and every Secret volume is mounted
    read-only with a mode of at most 0440.

    The cluster's admission policy is the real enforcement (Phase 02 delivery);
    this is the same rules applied on our side, so a violated manifest is never
    even sent. Fail closed: a manifest that cannot be checked is refused, and
    the caller reports a dispatch failure rather than an unexplained Pending
    pod.

    Manual scan 07-2: `build_image` is the build sandbox image the job froze and `build_registry_secret` the name of
    the attempt's registry Secret (None when the profile has no credential); `_build_sandbox_violations` holds the
    sandbox to the six rules of plan section 3, and a seventh: the sandbox's test-only `--allow-loopback-http` switch.

    MS-07C: `image_registry_secret` is the name of the attempt's image registry Secret (None when the scan froze no
    profile); `_image_registry_violations` holds it to one volume, of that Secret, on the image scan container only.

    REG-CA-01: `registry_ca_secret` is the name of the attempt's registry CA Secret (None when the Job has none);
    `_registry_ca_violations` holds it to one volume, of that Secret, mounted read-only at REGISTRY_CA_MOUNT_PATH in
    `build-sandbox` and the image scan container only.
    """
    violations = []
    try:
        pod_spec = manifest['spec']['template']['spec']
    except (KeyError, TypeError):
        return ['manifest has no pod spec']

    if pod_spec.get('automountServiceAccountToken') is not False:
        violations.append('pod must set automountServiceAccountToken: false')
    if pod_spec.get('hostNetwork') is True:
        violations.append('hostNetwork is not allowed')
    if pod_spec.get('hostPID') is True:
        violations.append('hostPID is not allowed')
    if pod_spec.get('hostIPC') is True:
        violations.append('hostIPC is not allowed')
    pod_sc = pod_spec.get('securityContext') or {}
    if pod_sc.get('runAsNonRoot') is not True:
        violations.append('pod must run as non-root')

    containers = list(pod_spec.get('initContainers') or []) + list(pod_spec.get('containers') or [])
    if not containers:
        violations.append('pod has no containers')
    for container in containers:
        name = container.get('name', '<unnamed>')
        sc = container.get('securityContext') or {}
        if sc.get('privileged'):
            violations.append(f'{name}: privileged is not allowed')
        if sc.get('allowPrivilegeEscalation') is not False:
            violations.append(f'{name}: allowPrivilegeEscalation must be false')
        if sc.get('readOnlyRootFilesystem') is not True:
            violations.append(f'{name}: root filesystem must be read-only')
        caps = sc.get('capabilities') or {}
        if sorted(caps.get('drop') or []) != ['ALL']:
            violations.append(f'{name}: capabilities must drop ALL')
        if (sc.get('seccompProfile') or {}).get('type') != 'RuntimeDefault':
            violations.append(f'{name}: seccomp profile must be RuntimeDefault')
        if not container.get('resources', {}).get('limits'):
            violations.append(f'{name}: resource limits are required')
        image = str(container.get('image') or '')
        if not re.search(r'@sha256:[0-9a-fA-F]{64}$', image):
            violations.append(f'{name}: image must be pinned by sha256 digest')
        for mount in container.get('volumeMounts') or []:
            if mount.get('mountPath') in ('/', '/host', '/var/run/docker.sock'):
                violations.append(f'{name}: forbidden mount path {mount.get("mountPath")}')
        for env in container.get('env') or []:
            if (env.get('valueFrom') or {}).get('secretKeyRef'):
                violations.append(f'{name}: secrets must be mounted as files, not env vars')
        # `envFrom[].secretRef` puts every key of a Secret into the environment (MS07-07).
        for source in container.get('envFrom') or []:
            if not isinstance(source, dict) or source.get('secretRef') is not None:
                violations.append(f'{name}: secrets must be mounted as files, not env vars')

    # A ConfigMap or claim brings data the runner only reads (AIR-04's Semgrep rules), and a Secret a credential it
    # only reads (INT-08 part 4 added the feed login): both ends read-only.
    shared = {volume.get('name') for volume in pod_spec.get('volumes') or []
              if 'configMap' in volume or 'persistentVolumeClaim' in volume or 'secret' in volume}
    for container in containers:
        for mount in container.get('volumeMounts') or []:
            if mount.get('name') in shared and mount.get('readOnly') is not True:
                violations.append(f"{container.get('name', '<unnamed>')}: volume {mount.get('name')} "
                                  f"must be mounted read-only")
    # K8S-1 4.3: a scan sees the scanner-db claim only through its five directories (INT-09-MVN-B added `maven`), never
    # the claim's root.
    for container in containers:
        for mount in container.get('volumeMounts') or []:
            if mount.get('name') == SCANNER_DB_VOLUME_NAME and mount.get('subPath') not in SCANNER_DB_SUBPATHS:
                violations.append(f"{container.get('name', '<unnamed>')}: the {SCANNER_DB_VOLUME_NAME} volume may only "
                                  f"be mounted as one of its subPaths {', '.join(SCANNER_DB_SUBPATHS)}")
    for volume in pod_spec.get('volumes') or []:
        name = volume.get('name', '<unnamed>')
        if 'persistentVolumeClaim' in volume and (volume['persistentVolumeClaim'] or {}).get('readOnly') is not True:
            violations.append(f'volume {name}: a persistentVolumeClaim must be read-only')
        if 'hostPath' in volume:
            violations.append(f'volume {name}: hostPath is not allowed')
        if 'projected' in volume:
            violations.append(f'volume {name}: projected volumes are not allowed')
        if not any(key in volume for key in ('emptyDir', 'secret', 'configMap',
                                             'persistentVolumeClaim')):
            violations.append(f'volume {name}: unsupported volume type')
        if 'secret' in volume:
            source = volume['secret'] or {}
            modes = [source.get('defaultMode')] + [item.get('mode') for item in source.get('items') or []
                                                   if item.get('mode') is not None]
            # No defaultMode is Kubernetes' 0644: world-readable.
            if any(not isinstance(mode, int) or mode & ~SECRET_VOLUME_MAX_MODE for mode in modes):
                violations.append(f'volume {name}: a Secret volume must set defaultMode 0440 or narrower')
    violations += _grype_db_violations(pod_spec, containers)
    violations += _feed_registry_violations(pod_spec, containers, feed_credential_secret)
    violations += _image_registry_violations(manifest, pod_spec, containers, image_registry_secret)
    violations += _registry_ca_violations(pod_spec, containers, registry_ca_secret)
    labels = ((manifest.get('spec') or {}).get('template') or {}).get('metadata', {}).get('labels') or {}
    violations += _build_sandbox_violations(pod_spec, containers, labels, build_image, build_registry_secret)
    # DAST-20-B: `zap_image_ref` is the pinned ZAP image the dispatcher configured (None: the image is held to the
    # digest rule above only); the other DAST rules apply to every pod.
    # DAST-20-D: `dast_login_secret` is the attempt's scan login Secret (None: no login), allowed in scanner-zap only.
    violations += _dast_violations(pod_spec, containers, labels, zap_image_ref, dast_login_secret)
    # DAST-20-E: `dast_spec_config_map` is the attempt's API document ConfigMap (None: none), in scanner-zap only; the
    # API scan's home seed container runs the ZAP image and mounts only zap-home.
    violations += _dast_spec_violations(pod_spec, containers, labels, dast_spec_config_map)
    violations += _zap_home_seed_violations(containers, labels, zap_image_ref)
    return violations


def _grype_db_violations(pod_spec, containers):
    """MS-GRYPE-01: the Grype database volume is an emptyDir with a size limit (and no `medium`, so it is disk, not memory),
    mounted read-write at GRYPE_DB_PATH in the Grype scanner container and in no other container. The scan reads and writes
    it, and nothing else of the pod may see the database or fill it."""
    violations = []
    grype_name = SCANNER_CONTAINER_NAMES['Grype']
    for volume in pod_spec.get('volumes') or []:
        if volume.get('name') != GRYPE_DB_VOLUME_NAME:
            continue
        source = volume.get('emptyDir')
        if not isinstance(source, dict):
            violations.append(f'volume {GRYPE_DB_VOLUME_NAME}: must be an emptyDir')
        elif not str(source.get('sizeLimit') or '').strip():
            violations.append(f'volume {GRYPE_DB_VOLUME_NAME}: an emptyDir without a sizeLimit is not allowed')
        elif source.get('medium'):
            violations.append(f'volume {GRYPE_DB_VOLUME_NAME}: must be disk-backed, not a medium')
    for container in containers:
        name = container.get('name', '<unnamed>')
        for mount in container.get('volumeMounts') or []:
            if mount.get('name') != GRYPE_DB_VOLUME_NAME:
                continue
            if name != grype_name:
                violations.append(f'{name}: the {GRYPE_DB_VOLUME_NAME} volume may only be mounted in {grype_name}')
            elif mount.get('mountPath') != GRYPE_DB_PATH or mount.get('readOnly') or mount.get('subPath'):
                violations.append(f'{name}: the {GRYPE_DB_VOLUME_NAME} volume is mounted read-write at {GRYPE_DB_PATH}, whole')
    return violations


def _build_sandbox_violations(pod_spec, containers, labels, build_image, build_registry_secret):
    """Manual scan 07-2, the six rules of plan section 3 (fail closed; the cluster's admission policy repeats 1 to 3):

    1. `build-sandbox` mounts none of the clone and callback credentials, the scanner database, the Semgrep rules, the
       shared /tmp or the feed login, and sees the workspace only as `subPath: src`, read-only.
    2. The registry credential volume is mounted by `build-sandbox` only, and it mounts no other Secret; the volume is
       the attempt's Secret.
    3. The `build` volume is writable in `build-sandbox` only, read-only in `scanner-depcheck`, in `scanner-trivy` only as
       `subPath: deps`, read-only, at /build/deps (MS-07N), absent elsewhere; the sandbox's own /tmp is its alone.
    4. Secret volumes are only the clone and callback credentials, the registry credential, the feed login and (MS-07C)
       the image registry login.
    5. `build-sandbox` runs the frozen build image, pinned by digest; every other container runs one (the runner) image.
    6. The pod carries `secops.io/build-sandbox` exactly when it has the `build-sandbox` container, with the Maven
       profile's `secops.io/build-registry` or (MS-07N) a NuGet label; a NuGet label (`secops.io/nuget-public`,
       `secops.io/nuget-feed-<id>`) is "true" and only on a pod with the sandbox.
    7. `build-sandbox` is never started with `--allow-loopback-http` (the sandbox's own tests' switch, 07-1).
    """
    violations = []
    sandbox = next((c for c in containers if c.get('name') == BUILD_SANDBOX_CONTAINER), None)
    volumes = {volume.get('name'): volume for volume in pod_spec.get('volumes') or []}
    secret_volumes = {name for name, volume in volumes.items() if 'secret' in volume}

    # 6
    if (sandbox is not None) != (LABEL_BUILD_SANDBOX in labels):
        violations.append(f'pod must carry the {LABEL_BUILD_SANDBOX} label exactly when it has the '
                          f'{BUILD_SANDBOX_CONTAINER} container')
    elif sandbox is not None and (labels.get(LABEL_BUILD_SANDBOX) != 'true'
                                  or not (labels.get(LABEL_BUILD_REGISTRY) or _nuget_label_keys(labels))):
        violations.append(f'pod must label the build sandbox {LABEL_BUILD_SANDBOX}=true with its '
                          f'{LABEL_BUILD_REGISTRY}')
    # 6, MS-07N: a NuGet feed label names a profile by its id, is "true", and is only on a pod with the sandbox
    for key in _nuget_label_keys(labels):
        if sandbox is None:
            violations.append(f'pod must not carry the {key} label without the {BUILD_SANDBOX_CONTAINER} container')
        elif labels.get(key) != 'true' or (key != LABEL_NUGET_PUBLIC and not _NUGET_FEED_LABEL.fullmatch(key)):
            violations.append(f'pod label {key} must be {LABEL_NUGET_PUBLIC} or {LABEL_NUGET_FEED_PREFIX}<profile id>, '
                              f'set to "true"')
    # 4
    for name in sorted(secret_volumes - set(ALLOWED_SECRET_VOLUMES)):
        violations.append(f'volume {name}: a Secret volume must be one of {", ".join(ALLOWED_SECRET_VOLUMES)}')
    # 2: the volume itself
    if BUILD_REGISTRY_VOLUME_NAME in volumes:
        source = volumes[BUILD_REGISTRY_VOLUME_NAME].get('secret')
        if (not isinstance(source, dict) or not build_registry_secret or sandbox is None
                or source.get('secretName') != build_registry_secret or source.get('items')):
            violations.append(f'volume {BUILD_REGISTRY_VOLUME_NAME}: must be the attempt\'s registry Secret, for the '
                              f'{BUILD_SANDBOX_CONTAINER} container')
    for container in containers:
        name = container.get('name', '<unnamed>')
        for mount in container.get('volumeMounts') or []:
            volume = mount.get('name')
            if container is sandbox:
                # 1, and 2: no other Secret in the sandbox
                if volume in SANDBOX_FORBIDDEN_VOLUMES:
                    violations.append(f'{name}: must not mount {volume}')
                elif volume in secret_volumes and volume not in (BUILD_REGISTRY_VOLUME_NAME, REGISTRY_CA_VOLUME_NAME):
                    violations.append(f'{name}: must not mount the Secret volume {volume}')
                elif volume == 'workspace' and (mount.get('subPath') != 'src' or mount.get('readOnly') is not True):
                    violations.append(f'{name}: must see the workspace only as subPath src, read-only')
                elif volume == BUILD_REGISTRY_VOLUME_NAME and mount.get('readOnly') is not True:
                    violations.append(f'{name}: the registry credential must be mounted read-only')
                continue
            # 2, 3: the sandbox's own volumes stay in the sandbox
            if volume in (BUILD_REGISTRY_VOLUME_NAME, SANDBOX_TMP_VOLUME_NAME):
                violations.append(f'{name}: {volume} may only be mounted in {BUILD_SANDBOX_CONTAINER}')
            elif volume == BUILD_VOLUME_NAME and name == SCANNER_CONTAINER_NAMES['Trivy']:
                # 3, MS-07N: Trivy sees only the copied lock files, read-only
                if (mount.get('subPath') != BUILD_DEPS_SUBPATH or mount.get('readOnly') is not True
                        or mount.get('mountPath') != BUILD_DEPS_PATH or sandbox is None):
                    violations.append(f'{name}: the {BUILD_VOLUME_NAME} volume may only be mounted as subPath '
                                      f'{BUILD_DEPS_SUBPATH}, read-only, at {BUILD_DEPS_PATH}')
            elif volume == BUILD_VOLUME_NAME:
                if name != SCANNER_CONTAINER_NAMES['Dependency-Check']:
                    violations.append(f'{name}: the {BUILD_VOLUME_NAME} volume may only be mounted in '
                                      f'{BUILD_SANDBOX_CONTAINER} and {SCANNER_CONTAINER_NAMES["Dependency-Check"]}')
                elif mount.get('readOnly') is not True:
                    violations.append(f'{name}: the {BUILD_VOLUME_NAME} volume must be mounted read-only')
    if sandbox is not None and BUILD_REGISTRY_VOLUME_NAME not in volumes and build_registry_secret:
        violations.append(f'{BUILD_SANDBOX_CONTAINER}: the registry credential volume is missing')
    # 5
    if sandbox is not None:
        image = str(sandbox.get('image') or '')
        if not build_image or image != build_image or not build_image_pinned(image):
            violations.append(f'{BUILD_SANDBOX_CONTAINER}: image must be the build sandbox image the scan froze, '
                              f'pinned by sha256 digest')
    # 7: the sandbox's loopback-http switch exists for its own tests' registry on 127.0.0.1; a Job never passes it
    if sandbox is not None:
        words = [str(word) for key in ('command', 'args') for word in sandbox.get(key) or []]
        if any(word == SANDBOX_TEST_ONLY_FLAG or word.startswith(SANDBOX_TEST_ONLY_FLAG + '=') for word in words):
            violations.append(f'{BUILD_SANDBOX_CONTAINER}: {SANDBOX_TEST_ONLY_FLAG} is for the sandbox\'s tests and is '
                              f'not allowed in a Job')
    # DAST-20-B: a DAST pod's ZAP container runs the pinned ZAP image (`_dast_violations` holds it to the configured one
    # and to a pod labelled `secops.io/kind: dast`); every other container still runs the one runner image. DAST-20-E: so
    # does an API scan's `zap-home-seed` (`_zap_home_seed_violations` holds it to the configured ZAP image).
    runner_images = {str(c.get('image') or '') for c in containers
                     if c is not sandbox
                     and c.get('name') not in (SCANNER_CONTAINER_NAMES[ZAP_SCANNER], ZAP_HOME_SEED_CONTAINER)}
    if len(runner_images) > 1:
        violations.append('every container but the build sandbox must run the one runner image')
    return violations


def _registry_ca_violations(pod_spec, containers, registry_ca_secret):
    """REG-CA-01: the registry CA certificates reach the Pod as one volume, of the attempt's Secret (no `items`), mounted
    read-only at REGISTRY_CA_MOUNT_PATH in `build-sandbox` and the image scan container only. Anything else that names
    the Secret, or the volume in another shape or place, is a violation."""
    violations = []
    secret = str(registry_ca_secret or '').strip()
    for volume in pod_spec.get('volumes') or []:
        name = volume.get('name', '<unnamed>')
        source = volume.get('secret') if isinstance(volume.get('secret'), dict) else None
        if name == REGISTRY_CA_VOLUME_NAME:
            if source is None or not secret or source.get('secretName') != secret or source.get('items'):
                violations.append(f"volume {name}: must be the attempt's registry CA Secret")
        elif secret and source is not None and source.get('secretName') == secret:
            violations.append(f'volume {name}: the registry CA Secret may only be the {REGISTRY_CA_VOLUME_NAME} volume')
    for container in containers:
        name = container.get('name', '<unnamed>')
        for mount in container.get('volumeMounts') or []:
            if mount.get('name') != REGISTRY_CA_VOLUME_NAME:
                continue
            if name not in REGISTRY_CA_CONTAINERS:
                violations.append(f'{name}: the registry CA may only be mounted in {", ".join(REGISTRY_CA_CONTAINERS)}')
            elif mount != REGISTRY_CA_MOUNT:
                violations.append(f'{name}: the registry CA must be mounted read-only at {REGISTRY_CA_MOUNT_PATH}')
    return violations


def _nuget_label_keys(labels):
    """The pod's MS-07N NuGet labels (`secops.io/nuget-public`, `secops.io/nuget-feed-*`), sorted."""
    return sorted(key for key in (labels or {})
                  if key == LABEL_NUGET_PUBLIC or str(key).startswith(LABEL_NUGET_FEED_PREFIX))


def _feed_registry_violations(pod_spec, containers, feed_credential_secret):
    """INT-08 part 4: the feed login reaches the Pod as one volume, of one Secret, on the filesystem Trivy container
    only. Anything else that names the frozen Secret, or the feed volume in another shape or place, is a violation."""
    violations = []
    secret = str(feed_credential_secret or '').strip()
    for volume in pod_spec.get('volumes') or []:
        name = volume.get('name', '<unnamed>')
        source = volume.get('secret') if isinstance(volume.get('secret'), dict) else None
        if name == FEED_REGISTRY_VOLUME_NAME:
            if source is None or not secret or source.get('secretName') != secret:
                violations.append(f'volume {name}: must be the Secret the scan froze for the feed login')
            elif source.get('items') != [{'key': FEED_REGISTRY_SECRET_KEY, 'path': FEED_REGISTRY_FILE}]:
                violations.append(f'volume {name}: must project only {FEED_REGISTRY_SECRET_KEY} as '
                                  f'{FEED_REGISTRY_FILE}')
        elif secret and source is not None and source.get('secretName') == secret:
            violations.append(f'volume {name}: the feed login Secret may only be the {FEED_REGISTRY_VOLUME_NAME} '
                              f'volume')
    for container in containers:
        name = container.get('name', '<unnamed>')
        for mount in container.get('volumeMounts') or []:
            if mount.get('name') != FEED_REGISTRY_VOLUME_NAME:
                continue
            if name not in FEED_CREDENTIAL_CONTAINERS:
                violations.append(f'{name}: the feed login may only be mounted in '
                                  f'{", ".join(FEED_CREDENTIAL_CONTAINERS)}')
            elif mount != FEED_REGISTRY_MOUNT:
                violations.append(f'{name}: the feed login must be mounted read-only at {FEED_REGISTRY_PATH}')
    return violations


def _image_registry_violations(manifest, pod_spec, containers, image_registry_secret):
    """MS-07C: the image registry login reaches the Pod as one volume, of the attempt's Secret, on the image scan
    container only, read-only at IMAGE_REGISTRY_PATH. Anything else that names that Secret, the volume in another shape
    or place, a `DOCKER_CONFIG` pointing at it elsewhere, or a `valueFrom` in the image scan's environment, is a
    violation. The pod carries the network label exactly when it has the volume."""
    violations = []
    secret = str(image_registry_secret or '').strip()
    has_volume = False
    for volume in pod_spec.get('volumes') or []:
        name = volume.get('name', '<unnamed>')
        source = volume.get('secret') if isinstance(volume.get('secret'), dict) else None
        if name == IMAGE_REGISTRY_VOLUME_NAME:
            has_volume = True
            if source is None or not secret or source.get('secretName') != secret:
                violations.append(f"volume {name}: must be the attempt's image registry Secret")
            elif source.get('items') != [{'key': IMAGE_REGISTRY_SECRET_KEY, 'path': IMAGE_REGISTRY_FILE}]:
                violations.append(f'volume {name}: must project only {IMAGE_REGISTRY_SECRET_KEY} as '
                                  f'{IMAGE_REGISTRY_FILE}')
        elif secret and source is not None and source.get('secretName') == secret:
            violations.append(f'volume {name}: the image registry Secret may only be the '
                              f'{IMAGE_REGISTRY_VOLUME_NAME} volume')
    for container in containers:
        name = container.get('name', '<unnamed>')
        is_image_scan = name in IMAGE_CREDENTIAL_CONTAINERS
        mounts = container.get('volumeMounts') or []
        for mount in mounts:
            if mount.get('name') != IMAGE_REGISTRY_VOLUME_NAME:
                continue
            if not is_image_scan:
                violations.append(f'{name}: the image registry login may only be mounted in '
                                  f'{", ".join(IMAGE_CREDENTIAL_CONTAINERS)}')
            elif mount != IMAGE_REGISTRY_MOUNT:
                violations.append(f'{name}: the image registry login must be mounted read-only at '
                                  f'{IMAGE_REGISTRY_PATH}')
        mounted = any(mount.get('name') == IMAGE_REGISTRY_VOLUME_NAME for mount in mounts)
        for env in container.get('env') or []:
            if is_image_scan and 'valueFrom' in env:
                violations.append(f'{name}: the image scan takes no environment value from a reference')
            if env.get('name') != 'DOCKER_CONFIG':
                continue
            if is_image_scan:
                if not mounted or env.get('value') != IMAGE_REGISTRY_PATH:
                    violations.append(f'{name}: DOCKER_CONFIG must be {IMAGE_REGISTRY_PATH}, and only with the image '
                                      f'registry login mounted')
            elif env.get('value') == IMAGE_REGISTRY_PATH:
                violations.append(f'{name}: DOCKER_CONFIG may only name {IMAGE_REGISTRY_PATH} in '
                                  f'{", ".join(IMAGE_CREDENTIAL_CONTAINERS)}')
    labels = ((manifest.get('spec') or {}).get('template') or {}).get('metadata', {}).get('labels') or {}
    if (has_volume or LABEL_IMAGE_REGISTRY in labels) and any(c.get('name') == BUILD_SANDBOX_CONTAINER for c in containers):
        violations.append(f'the {LABEL_IMAGE_REGISTRY} pod label (a private registry\'s network rule) may not be on a pod '
                          f'with the {BUILD_SANDBOX_CONTAINER} container')
    if has_volume != (LABEL_IMAGE_REGISTRY in labels):
        violations.append(f'pod must carry the {LABEL_IMAGE_REGISTRY} label exactly when it has the '
                          f'{IMAGE_REGISTRY_VOLUME_NAME} volume')
    return violations
