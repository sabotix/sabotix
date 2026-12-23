"""RUNNER-01 part 1.3: what a pull runner is told to run for one attempt of one scan job (plan 4.3, 6.4).

The dashboard decides what runs: the steps, their exact arguments, the credentials each step may see, the volumes and
the non-secret files. The runner decides only how it runs them (its executor, its own image, its own dashboard address).

**One source of arguments.** The steps are read off the Kubernetes Job manifest the direct path builds
(`k8s_scan_job_service.build_job_manifest` / `build_dast_job_manifest`), rendered with the same job, tasks and settings.
That is the wrapper the brief allows: the argument builders are reachable today only through the manifest builder,
which also runs the refusals a dispatch makes when the Job is built (`assert_scanner_data_allowed`,
`assert_grype_database_available`, `assert_semgrep_rules_allowed`, the scanner and switch checks), so the lease path
gets them unchanged. Two Kubernetes inputs have no meaning for a runner and are filled with fixed placeholders, never
read from the settings and never sent: the runner image (`PLACEHOLDER_RUNNER_IMAGE`: a step runs in the runner's own
image, plan 4.3) and the callback address (`PLACEHOLDER_CALLBACK_BASE`: the uploader's `--callback-base` is the
runner's own configured address, plan 9.6, so the pair is taken off the uploader's arguments). Everything else in
`args` is byte for byte the manifest's: `tests/test_runner_01_plan.py` holds it to
`tests/fixtures/manual_scan_07_golden_manifests.json`. Phase 4.5 moves the builders here; until then nothing is moved.

**Field names.** Every key of the answer is a constant of `services/runner_protocol.py` (the runner reads the same
names from its own copy); `docs/runner-protocol.md` describes the answer field by field. A field no runner reads is not
sent (part 2.5 contract alignment: no `git_info`, `tags`, job `features` or step `resources`). Part 4.2a: a runner
whose executor is `kubernetes` also gets `pod` (`kubernetes_pod`): the labels, annotations, volumes, and per step the
mounts, variables and requests and limits it needs to render this Job byte for byte; no other runner gets it.

**Secrets.** The credential values are read at the moment of the lease from the sources `_submit` reads
(`clone_options`, `_build_sandbox_for`, `_image_registry_for`, `_registry_ca_for`, `dast_login_service.dispatch_material`,
`_dast_spec_for`) and go only into the answer: never into the snapshot (not even a Secret's name), a log line, an audit
row or an exception's text. The feed registry login (`feed-registry`) is never carried (plan 7.4 rule 6): the step
names a `provided` volume and the runner supplies it from its own configuration; the intel feed's licence key is in no
answer at all.
"""
import copy
import re

from services import k8s_job_render as render
from services import k8s_scan_job_service as k8s
from services import manual_scan_service as ms
from services import runner_protocol as protocol
from services import scan_runner_registry as registry
from utils.errors import N_

#: A digest-pinned reference that stands for "the runner's own image" while the manifest is rendered. Never sent.
PLACEHOLDER_RUNNER_IMAGE = 'runner.invalid/runner@sha256:' + '0' * 64
#: Stands for "the runner's own dashboard address" while the manifest is rendered. Never sent (`_uploader_args`).
PLACEHOLDER_CALLBACK_BASE = 'https://callback.invalid'
#: Part 3.1: stands for "the ZAP image the runner runs in" while a DAST manifest is rendered for a runner that keeps the
#: ZAP image itself (`runner_keeps_zap_image`). Never sent: `images.zap` is null in that answer.
PLACEHOLDER_ZAP_IMAGE = 'zap.invalid/zap@sha256:' + '0' * 64
CALLBACK_BASE_FLAG = protocol.UPLOAD_CALLBACK_FLAG

#: The closed vocabulary of `steps[].command` (plan 4.3); a runner refuses any other word.
STEP_COMMANDS = protocol.STEP_COMMANDS
#: Which image a step runs in: the runner's own, the ZAP image (`images.zap`) or the build sandbox's (`images.build`).
STEP_IMAGES = protocol.STEP_IMAGES

#: Pod Secret volumes that become a credential of the answer, by the credential's name.
CREDENTIAL_VOLUMES = {
    'clone-credential': protocol.CREDENTIAL_CLONE,
    'callback-credential': protocol.CREDENTIAL_CALLBACK,
    k8s.IMAGE_REGISTRY_VOLUME_NAME: protocol.CREDENTIAL_IMAGE_REGISTRY,
    k8s.REGISTRY_CA_VOLUME_NAME: protocol.CREDENTIAL_REGISTRY_CA,
    k8s.BUILD_REGISTRY_VOLUME_NAME: protocol.CREDENTIAL_BUILD_REGISTRY,
    k8s.DAST_LOGIN_VOLUME: protocol.CREDENTIAL_DAST_LOGIN,
}
#: Pod volumes the runner supplies from its own configuration; the answer names them and their source, never content.
PROVIDED_SECRET_VOLUMES = frozenset({k8s.FEED_REGISTRY_VOLUME_NAME})
#: Pod ConfigMap volumes whose content the answer carries as `files` (non-secret job files).
FILE_VOLUMES = frozenset({k8s.DAST_SPEC_VOLUME})

#: Plan 4.3 `runner_info`, and plan 4.6's design values (code constants, not settings).
TRACE_UPDATE_INTERVAL_SECONDS = protocol.TRACE_UPDATE_INTERVAL_SECONDS
RUNNER_KEEPALIVE_SECONDS = protocol.KEEPALIVE_SECONDS

TAG_DAST = 'dast'
TAG_BUILD_SANDBOX = 'build-sandbox'

_MODE_TEXT = re.compile(r'^0[0-7]{3}$')


class PlanError(RuntimeError):
    """The rendered manifest has a part this module does not know how to hand to a runner: a code defect, not a
    refusal of the job (the lease is rolled back and the request answers 500)."""


def job_tags(job, tasks=None):
    """The job's derived tags (plan 5.2): `dast` for a DAST job; `build-sandbox` when the Job would get the build
    sandbox (a Dependency-Check task, or a Trivy task of a job that froze `build_nuget_registries`, the two cases in
    which `k8s.job_sandbox_plan` gives a plan or refuses). From the job alone: no setting and no secret is read."""
    tasks = list(job.tasks if tasks is None else tasks)
    scanners = {task.scanner for task in tasks}
    tags = set()
    if k8s.is_dast_job(job):
        tags.add(TAG_DAST)
    snapshot = getattr(job, 'config_snapshot', None) or {}
    if 'Dependency-Check' in scanners or ('Trivy' in scanners and 'build_nuget_registries' in snapshot):
        tags.add(TAG_BUILD_SANDBOX)
    return tags


def needs_scanner_data_volume(job, settings=None):
    """Plan 5.2 / 7.4 rule 3: whether only a runner reporting `scanner_data: "volume"` may take the job: its snapshot
    runs in feed mode or froze a scanner database volume (the live setting when the snapshot has no key, as the
    argument builders read it)."""
    if k8s.feed_mode(job, settings):
        return True
    return ms.parse_scanner_db_volume(k8s._snapshot_value(job, settings, 'scanner_db_volume', '')) is not None


def provided_volumes(job, settings=None):
    """The volumes, other than the scanner database, that the job's plan names as `provided` (a runner supplies them
    from its own configuration, plan 7.4 rule 6): the feed registry login of a filesystem Trivy task, and the frozen
    local Semgrep rules of a Semgrep task. The same predicates the manifest builder applies; routing gives the job only
    to a runner that lists each of them in `features.volumes` (`runner_lease_service.runner_can_take`). A frozen value
    that cannot be read counts as needed (the lease then refuses the job as `_submit` does). The scanner database
    volume is not listed here: `needs_scanner_data_volume` routes it (`scanner_data: volume`)."""
    scanners = {task.scanner for task in job.tasks}
    needed = set()
    if 'Trivy' in scanners and k8s.feed_registry_secret(job, settings):
        needed.add(k8s.FEED_REGISTRY_VOLUME_NAME)
    if 'Semgrep' in scanners:
        try:
            if k8s._semgrep_rules_volume(job) is not None:
                needed.add(k8s.SEMGREP_RULES_VOLUME_NAME)
        except ms.ManualScanError:
            needed.add(k8s.SEMGREP_RULES_VOLUME_NAME)
    return needed


# -- RUNNER-01 F9: the data components a job reads from its runner ----------------------------------------------------

def announced_components(runner_info):
    """The data components a runner announces it holds: the keys of `features.scanner_data_updated`, read with the
    registry's strict rule (`parse_data_dates`), or None when it announces none. Presence only: the times are the
    readiness page's (their age), never a routing condition. A runner that announces none is routed as before."""
    features = (runner_info or {}).get(protocol.INFO_FEATURES) if isinstance(runner_info, dict) else None
    if not isinstance(features, dict):
        return None
    held = frozenset(registry.parse_data_dates(features.get(protocol.FEATURE_SCANNER_DATA_UPDATED)))
    return held or None


def _frozen_volume(job):
    """Whether the job froze a scanner database volume (the rule the manifest mounts it by,
    `k8s._scanner_db_plan_volume`: the snapshot only). A value that cannot be read counts as frozen, the strict side."""
    try:
        return k8s._scanner_db_plan_volume(job) is not None
    except ms.ManualScanError:
        return True


def reads_runner_data(job, scanner, runner_info, settings=None):
    """Whether `scanner`'s step of `job` reads scanner data this runner keeps. `cache`: every scanner of
    `SCANNER_DATA_COMPONENTS` (`apply_cache_mode` binds the runner's data for each). `volume`: a scanner that mounts the
    scanner database volume (`k8s.uses_scanner_db_volume`), when the job froze one; without it the scan downloads its
    data as before. `none`: nothing."""
    if scanner not in protocol.SCANNER_DATA_COMPONENTS:
        return False
    mode = runner_scanner_data(runner_info)
    if mode == protocol.SCANNER_DATA_CACHE:
        return True
    if mode == protocol.SCANNER_DATA_VOLUME:
        return _frozen_volume(job) and k8s.uses_scanner_db_volume(scanner, job, settings)
    return False


def data_components_needed(job, runner_info, settings=None):
    """Every component the job's scanners read from this runner's data (`SCANNER_DATA_COMPONENTS`)."""
    needed = set()
    for task in job.tasks:
        if reads_runner_data(job, task.scanner, runner_info, settings):
            needed.update(protocol.SCANNER_DATA_COMPONENTS[task.scanner])
    return frozenset(needed)


def missing_data_components(job, runner_info, settings=None):
    """F9: the components the job reads from this runner's data that the runner does not announce. Empty when the
    runner announces no component at all: such a runner is routed as before (its pod may still fail to start on a
    missing directory, which the Kubernetes executor reports after `STUCK_WAITING`'s time)."""
    held = announced_components(runner_info)
    if held is None:
        return frozenset()
    return data_components_needed(job, runner_info, settings) - held


def runner_lacks_data_for(scanner, runner_info):
    """Whether a `cache` runner leaves `scanner` out because it does not hold that scanner's data (a cache runner
    announces a scanner that keeps a database only once every component it reads is complete, and only for the
    scanners of its `data_scanners`). Read for the sentence a person sees, never for routing."""
    if runner_scanner_data(runner_info) != protocol.SCANNER_DATA_CACHE:
        return False
    components = protocol.SCANNER_DATA_COMPONENTS.get(scanner)
    if not components:
        return False
    return not set(components) <= (announced_components(runner_info) or frozenset())


def runner_keeps_zap_image(executor):
    """Plan 7.2, part 3.1: whether a runner of this executor runs ZAP from an image of its own configuration (an
    `in-process` runner runs inside the ZAP image its Compose file pins), so its DAST job answer neither needs nor reads
    the ZAP image setting. Any other executor (none reported too: the strict side) gets `images.zap` from the setting.
    `dast_runner_gate.needs_zap_image_setting` asks this, so the readiness row and the lease agree."""
    return executor == protocol.EXECUTOR_IN_PROCESS


class _RenderSettings:
    """The job's settings with the runner image replaced by `PLACEHOLDER_RUNNER_IMAGE` (so rendering neither needs nor
    reads MANUAL_SCAN_AGENT_IMAGE, a Kubernetes-path setting), and, with `own_zap_image`, the ZAP image by
    `PLACEHOLDER_ZAP_IMAGE` (the ZAP image setting is not read). Every other read goes to the real settings."""

    _AGENT_IMAGE_KEYS = ('MANUAL_SCAN_AGENT_IMAGE', 'MANUAL_SCAN_AGENT_IMAGE_DIGEST')

    def __init__(self, settings, own_zap_image=False):
        self._settings = settings
        self._own_zap_image = own_zap_image

    def image_for(self, scanner):
        if self._own_zap_image and scanner == k8s.ZAP_SCANNER:
            return PLACEHOLDER_ZAP_IMAGE
        image_for = getattr(self._settings, 'image_for', None)
        return image_for(scanner) if image_for else ''

    def image_digest_for(self, scanner):
        if self._own_zap_image and scanner == k8s.ZAP_SCANNER:
            return ''
        digest_for = getattr(self._settings, 'image_digest_for', None)
        return digest_for(scanner) if digest_for else ''

    def _get(self, key, default):
        if key == 'MANUAL_SCAN_AGENT_IMAGE':
            return PLACEHOLDER_RUNNER_IMAGE
        if key == 'MANUAL_SCAN_AGENT_IMAGE_DIGEST':
            return ''
        return self._settings._get(key, default)

    def __getattr__(self, name):
        return getattr(self._settings, name)


def render_manifest(job, tasks, *, settings, clone_username=None, clone_ca=False, clone_auth_scheme=None,
                    clone_uri=None, registry_ca_secret=None, proxy_env=(), own_zap_image=False):
    """The direct path's Job manifest for this attempt, rendered with the placeholders above. Pure (no database, no
    secret): `tests/test_runner_01_plan.py` calls it on the golden cases' jobs."""
    return k8s.build_job_manifest(
        job, list(tasks),
        callback_base_url=PLACEHOLDER_CALLBACK_BASE,
        callback_secret=k8s.callback_secret_name(job.id, job.attempt),
        clone_secret=k8s.clone_secret_name(job.id, job.attempt),
        settings=_RenderSettings(settings, own_zap_image), attempt=job.attempt,
        clone_username=clone_username, clone_ca=clone_ca, proxy_env=proxy_env,
        clone_auth_scheme=clone_auth_scheme, clone_uri=clone_uri, registry_ca_secret=registry_ca_secret)


def render_inputs(job, tasks, *, settings, clone_username=None, clone_ca=False, clone_auth_scheme=None,
                  clone_uri=None, registry_ca_secret=None, proxy_env=(), own_zap_image=False):
    """RUNNER-01 part 4.2a: `render_manifest`'s two plain values, `(plan, cluster)` (`k8s_job_render` describes both),
    with the same placeholders: `k8s.render_job_manifest(*render_inputs(...))` is `render_manifest(...)`. The plan
    becomes the answer's `pod` for a Kubernetes runner (`kubernetes_pod`); the cluster value is never sent."""
    return k8s.job_manifest_inputs(
        job, list(tasks),
        callback_base_url=PLACEHOLDER_CALLBACK_BASE,
        callback_secret=k8s.callback_secret_name(job.id, job.attempt),
        clone_secret=k8s.clone_secret_name(job.id, job.attempt),
        settings=_RenderSettings(settings, own_zap_image), attempt=job.attempt,
        clone_username=clone_username, clone_ca=clone_ca, proxy_env=proxy_env,
        clone_auth_scheme=clone_auth_scheme, clone_uri=clone_uri, registry_ca_secret=registry_ca_secret)


def kubernetes_pod(runner_info, plan, steps):
    """RUNNER-01 part 4.2a: the answer's `pod` (`k8s_job_render.pod_from_plan`) for a runner whose executor is
    `kubernetes`, or None. A field no runner reads is not sent: an `in-process` runner's answer is what it was. Not for a
    runner that announced `scanner_data: cache` either: its steps are the cache reading of the Job (`apply_cache_mode`),
    which has no pod of its own (a Kubernetes executor announces `volume` or `none` and refuses an answer without
    `pod`). `steps` are the answer's steps; the two must name the same steps in order, else `PlanError`."""
    if (runner_info or {}).get(protocol.INFO_EXECUTOR) != protocol.EXECUTOR_KUBERNETES:
        return None
    if runner_scanner_data(runner_info) == protocol.SCANNER_DATA_CACHE:
        return None
    pod = render.pod_from_plan(plan)
    if [step[protocol.STEP_NAME] for step in steps] != [step[protocol.POD_STEP_NAME] for step in
                                                          pod[protocol.POD_STEPS]]:
        raise PlanError('the steps of the answer and of its pod differ')
    return pod


def _step_command(container):
    name = container.get('name') or ''
    if name == 'checkout':
        command = protocol.COMMAND_CHECKOUT
    elif name == 'uploader':
        command = protocol.COMMAND_UPLOAD_REPORT
    elif name in (k8s.RUNNER_TOOLS_CONTAINER, k8s.ZAP_HOME_SEED_CONTAINER, k8s.BUILD_SANDBOX_CONTAINER):
        command = name
    elif name.startswith('scanner-'):
        command = protocol.COMMAND_RUN_SCANNER
    else:
        raise PlanError(f'container {name!r} has no step command')
    return command


def _step_image(container, *, zap_image, build_image):
    image = container.get('image')
    if image == PLACEHOLDER_RUNNER_IMAGE:
        return protocol.STEP_IMAGE_RUNNER
    if zap_image and image == zap_image:
        return protocol.IMAGE_ZAP
    if build_image and image == build_image:
        return protocol.IMAGE_BUILD
    raise PlanError(f'container {container.get("name")!r} runs an image this answer cannot name')


def _uploader_args(args):
    """The uploader's arguments without `--callback-base <placeholder>`: the runner writes its own address there."""
    if len(args) < 2 or args[0] != CALLBACK_BASE_FLAG or args[1] != PLACEHOLDER_CALLBACK_BASE:
        raise PlanError('the uploader arguments do not start with the callback address')
    return list(args[2:])


def _step_env(container):
    """Plain values only: a variable that refers to anything (a Secret, a field) is a part this answer cannot carry."""
    env = {}
    for item in container.get('env') or []:
        if 'value' not in item or set(item) - {'name', 'value'}:
            raise PlanError(f'container {container.get("name")!r} has a variable that is not a plain value')
        env[item['name']] = str(item['value'])
    if container.get('envFrom'):
        raise PlanError(f'container {container.get("name")!r} takes variables from a source')
    return env


def _mode_text(mode):
    text = f'0{int(mode):o}'
    return text if _MODE_TEXT.match(text) else None


def plan_from_manifest(manifest, *, secret_data=None, config_map_data=None, zap_image=None, build_image=None):
    """Turn a rendered manifest into the answer's `steps`, `credentials`, `volumes`, `files` and timeout.

    `secret_data` maps a Secret's name to its data (the values `_submit` would write), `config_map_data` a ConfigMap's
    name to its data. A credential carries only the keys its volume mounts (`items`, renamed to their paths), as the
    files would appear in the pod, the directory the step reads them from (`path`) and their mode. Returns a dict with
    the keys `steps`, `credentials`, `volumes`, `files` (each already in the answer's shape) and `timeout`; raises
    `PlanError` for a part it does not know (fail closed).
    """
    p = protocol
    secret_data = secret_data or {}
    config_map_data = config_map_data or {}
    pod = manifest['spec']['template']['spec']
    volumes_by_name = {volume['name']: volume for volume in pod.get('volumes') or []}

    credentials, volumes, files = {}, [], []
    for name, volume in volumes_by_name.items():
        if 'secret' in volume:
            source = volume['secret']
            if name in PROVIDED_SECRET_VOLUMES:
                volumes.append({p.VOLUME_NAME: name, p.VOLUME_TYPE: p.VOLUME_TYPE_PROVIDED, p.VOLUME_READ_ONLY: True,
                                p.VOLUME_SOURCE: {p.SOURCE_KIND: p.SOURCE_KIND_SECRET,
                                                  p.SOURCE_NAME: source['secretName']}})
                continue
            credential = CREDENTIAL_VOLUMES.get(name)
            if credential is None or source['secretName'] not in secret_data:
                raise PlanError(f'secret volume {name!r} has no credential')
            data = {key: str(value) for key, value in (secret_data[source['secretName']] or {}).items()}
            if source.get('items'):
                data = {item['path']: data[item['key']] for item in source['items'] if item['key'] in data}
            credentials[name] = {p.CREDENTIAL_NAME: credential, p.CREDENTIAL_FILES: data,
                                 p.CREDENTIAL_MODE: _mode_text(source.get('defaultMode', 0o400))}
        elif 'configMap' in volume:
            source = volume['configMap']
            if name in FILE_VOLUMES:
                if source['name'] not in config_map_data:
                    raise PlanError(f'file volume {name!r} has no content')
                files.append({p.FILE_NAME: name, p.FILE_FILES: dict(config_map_data[source['name']]),
                              p.FILE_MODE: _mode_text(source.get('defaultMode', 0o444))})
            else:
                volumes.append({p.VOLUME_NAME: name, p.VOLUME_TYPE: p.VOLUME_TYPE_PROVIDED, p.VOLUME_READ_ONLY: True,
                                p.VOLUME_SOURCE: {p.SOURCE_KIND: p.SOURCE_KIND_CONFIGMAP,
                                                  p.SOURCE_NAME: source['name']}})
        elif 'persistentVolumeClaim' in volume:
            claim = volume['persistentVolumeClaim']
            volumes.append({p.VOLUME_NAME: name, p.VOLUME_TYPE: p.VOLUME_TYPE_PROVIDED,
                            p.VOLUME_READ_ONLY: bool(claim.get('readOnly')),
                            p.VOLUME_SOURCE: {p.SOURCE_KIND: p.SOURCE_KIND_PVC, p.SOURCE_NAME: claim['claimName']}})
        elif 'emptyDir' in volume:
            entry = {p.VOLUME_NAME: name, p.VOLUME_TYPE: p.VOLUME_TYPE_SCRATCH}
            if (volume['emptyDir'] or {}).get('sizeLimit'):
                entry[p.VOLUME_SIZE_LIMIT] = str(volume['emptyDir']['sizeLimit'])
            volumes.append(entry)
        else:
            raise PlanError(f'volume {name!r} is of a kind this answer cannot name')

    credential_paths = {}
    steps = []
    containers = list(pod.get('initContainers') or []) + list(pod.get('containers') or [])
    for container in containers:
        command = _step_command(container)
        args = list(container.get('args') or [])
        if command == p.COMMAND_UPLOAD_REPORT:
            args = _uploader_args(args)
        step = {p.STEP_NAME: container['name'], p.STEP_COMMAND: command,
                p.STEP_IMAGE: _step_image(container, zap_image=zap_image, build_image=build_image),
                p.STEP_ARGS: args,
                p.STEP_ENV: _step_env(container),
                p.STEP_WORKING_DIR: container.get('workingDir'),
                p.STEP_CREDENTIALS: [], p.STEP_MOUNTS: []}
        user = (container.get('securityContext') or {}).get('runAsUser')
        if user is not None:
            step[p.STEP_USER] = int(user)
        for mount in container.get('volumeMounts') or []:
            name = mount['name']
            if name in credentials:
                step[p.STEP_CREDENTIALS].append(credentials[name][p.CREDENTIAL_NAME])
                credential_paths.setdefault(name, mount['mountPath'])
                if credential_paths[name] != mount['mountPath']:
                    raise PlanError(f'credential volume {name!r} is mounted at two paths')
                continue
            if name in FILE_VOLUMES:
                for entry in files:
                    if entry[p.FILE_NAME] == name:
                        entry.setdefault(p.FILE_PATH, mount['mountPath'])
                step[p.STEP_MOUNTS].append({p.MOUNT_VOLUME: name, p.MOUNT_PATH: mount['mountPath'],
                                            p.MOUNT_READ_ONLY: True})
                continue
            if name not in volumes_by_name:
                raise PlanError(f'mount of unknown volume {name!r}')
            plain = ((name == p.MOUNT_WORKSPACE and mount['mountPath'] == k8s.WORKSPACE_PATH)
                     or (name == p.MOUNT_TMP and mount['mountPath'] == '/tmp'))
            if plain and not mount.get('subPath') and not mount.get('readOnly'):
                step[p.STEP_MOUNTS].append(name)
                continue
            entry = {p.MOUNT_VOLUME: name, p.MOUNT_PATH: mount['mountPath'],
                     p.MOUNT_READ_ONLY: bool(mount.get('readOnly'))}
            if mount.get('subPath'):
                entry[p.MOUNT_SUB_PATH] = mount['subPath']
            step[p.STEP_MOUNTS].append(entry)
        steps.append(step)

    credential_list = []
    for name, credential in credentials.items():
        if name not in credential_paths:
            continue                                # a Secret no step mounts carries nothing to the runner
        credential_list.append(dict(credential, **{p.CREDENTIAL_PATH: credential_paths[name]}))
    return {'steps': steps, 'credentials': credential_list, 'volumes': volumes, 'files': files,
            'timeout': int(manifest['spec']['activeDeadlineSeconds'])}


#: `scanner_data: cache` (plan 7.1, part 2.4): where a cache runner's data is bound inside the work directories (`/tmp`
#: is the in-process executor's job directory; it can place nothing outside `/workspace` and `/tmp`). Trivy keeps its
#: databases under `k8s.TRIVY_CACHE_DIR`, as in `volume` mode.
CACHE_OSV_PATH = '/tmp/osv-db'
CACHE_GRYPE_PATH = '/tmp/grype-db'
#: The `source.name` of the `scanner-db` volume in a cache job's answer. The runner supplies the volume from its own
#: data directory and never reads this name; it only has to be there for the answer to be well formed.
CACHE_SOURCE_NAME = 'runner-data'
#: The Trivy flags a cache job drops (a mirror the snapshot froze: with the update skipped nothing is fetched from it; the
#: runner's own refresh reads `TRIVY_DB_REPOSITORY` from its environment).
_TRIVY_MIRROR_FLAGS = ('--db-repository', '--java-db-repository')
_TRIVY_SCANNERS = ('Trivy', 'Trivy Image')


def runner_scanner_data(runner_info):
    """The scanner data mode the runner announced (`features.scanner_data`); `none` when it announced nothing."""
    features = (runner_info or {}).get(protocol.INFO_FEATURES)
    mode = features.get(protocol.FEATURE_SCANNER_DATA) if isinstance(features, dict) else None
    return mode if mode in protocol.SCANNER_DATA_MODES else protocol.SCANNER_DATA_NONE


def _container_scanner(container):
    args = list(container.get('args') or [])
    if '--scanner' not in args or '--' not in args:
        return None, None
    flag = args.index('--scanner')
    return (args[flag + 1] if flag + 1 < len(args) else None), args.index('--')


def _data_mount(sub_path, path):
    return {'name': k8s.SCANNER_DB_VOLUME_NAME, 'mountPath': path, 'subPath': sub_path, 'readOnly': True}


def _cache_trivy(container, args, split):
    argv = args[split + 1:]
    if '--cache-dir' not in argv or argv.index('--cache-dir') + 1 >= len(argv):
        raise PlanError('a Trivy step without --cache-dir has no place for the runner-kept databases')
    kept, index = [], 0
    while index < len(argv):
        if argv[index] in _TRIVY_MIRROR_FLAGS:
            index += 2
            continue
        kept.append(argv[index])
        index += 1
    at = kept.index('--cache-dir') + 2
    kept[at:at] = ['--skip-db-update', '--skip-java-db-update']     # never `--offline-scan`: Maven parent POMs stay online
    container['args'] = args[:split + 1] + kept
    container['volumeMounts'] = list(container.get('volumeMounts') or []) + [
        _data_mount(f'trivy/{name}', f'{k8s.TRIVY_CACHE_DIR}/{name}') for name in ('db', 'java-db')]


def _cache_osv(container, args, split):
    argv = args[split + 1:]
    if '--output' not in argv:
        raise PlanError('an OSV-Scanner step without --output')
    at = argv.index('--output') + 2
    argv[at:at] = ['--offline']
    container['args'] = args[:split + 1] + argv
    container['volumeMounts'] = list(container.get('volumeMounts') or []) + [_data_mount('osv', CACHE_OSV_PATH)]
    container['env'] = list(container.get('env') or []) + [
        {'name': 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY', 'value': CACHE_OSV_PATH}]


def _cache_grype(container):
    """Grype reads the runner's database, read-only, and updates nothing: its own emptyDir (`grype-db`, 6 GiB, which the
    runner's 2 GiB `/tmp` could not hold) and the variable that points at it are replaced."""
    container['volumeMounts'] = [mount for mount in container.get('volumeMounts') or []
                                 if mount.get('name') != k8s.GRYPE_DB_VOLUME_NAME] + [
        _data_mount(protocol.SCANNER_DB_SUB_PATH_GRYPE, CACHE_GRYPE_PATH)]
    container['env'] = [item for item in container.get('env') or [] if item.get('name') != 'GRYPE_DB_CACHE_DIR'] + [
        {'name': 'GRYPE_DB_CACHE_DIR', 'value': CACHE_GRYPE_PATH}, {'name': 'GRYPE_DB_AUTO_UPDATE', 'value': 'false'}]


def apply_cache_mode(manifest):
    """The `scanner_data: cache` reading of a rendered manifest (plan 7.1): a copy in which the scanners that keep a
    database read the runner's own data, read-only, instead of downloading it.

    Trivy and Trivy Image get `--skip-db-update --skip-java-db-update` and the two database sub-paths, and not
    `--offline-scan` (the Maven parent POM lookup stays online); OSV-Scanner gets `--offline` and the `osv` sub-path;
    Grype gets the `grype` sub-path at `/tmp/grype-db` and `GRYPE_DB_AUTO_UPDATE=false` in place of its emptyDir.
    Every other container, and every argument not named here, is left as it was. The jobs of `volume` and `none`
    runners never come through here: their arguments are the manifest's, byte for byte."""
    manifest = copy.deepcopy(manifest)
    pod = manifest['spec']['template']['spec']
    if any(volume.get('name') == k8s.SCANNER_DB_VOLUME_NAME for volume in pod.get('volumes') or []):
        raise PlanError('a job that froze a scanner database volume is for a runner with scanner_data: volume')
    used = False
    for container in list(pod.get('initContainers') or []) + list(pod.get('containers') or []):
        scanner, split = _container_scanner(container)
        args = list(container.get('args') or [])
        if scanner in _TRIVY_SCANNERS:
            _cache_trivy(container, args, split)
        elif scanner == 'OSV-Scanner':
            _cache_osv(container, args, split)
        elif scanner == 'Grype':
            _cache_grype(container)
        else:
            continue
        used = True
    if used:
        volumes = [volume for volume in pod.get('volumes') or [] if volume.get('name') != k8s.GRYPE_DB_VOLUME_NAME]
        volumes.append({'name': k8s.SCANNER_DB_VOLUME_NAME,
                        'persistentVolumeClaim': {'claimName': CACHE_SOURCE_NAME, 'readOnly': True}})
        pod['volumes'] = volumes
    return manifest


def _job_info(job):
    """`job_info` (plan 4.3): what the job is, for the runner's own log line; no name, no address."""
    return {protocol.JOB_INFO_KIND: protocol.JOB_KIND_DAST if k8s.is_dast_job(job) else protocol.JOB_KIND_REPOSITORY,
            protocol.JOB_INFO_PROJECT_ID: job.project_id, protocol.JOB_INFO_ENVIRONMENT_ID: job.environment_id}


def build_plan(job, runner_info=None, *, session, settings, callback_token, clone_token=None, clone_auth_scheme=None,
               contract=None):
    """The job answer of plan 4.3 for the job's current attempt (already prepared: claimed, counted, slotted).

    `runner_info` is the runner's sanitized `info` (its contract, its scanner data mode and, for a DAST job, its executor
    are read: routing already matched the rest).
    `callback_token` is the attempt's job credential (issued by the caller in its own transaction), `clone_token` and
    `clone_auth_scheme` the clone credential `prepare_dispatch` read (None for a DAST job).

    **`scanner_data: cache` (part 2.4).** For a runner that announced `cache` the arguments are today's for the job's
    snapshot with the reading of `apply_cache_mode` applied after the admission check (plan 7.1): the database update
    skip flags without `--offline-scan`, the Grype database place and `GRYPE_DB_AUTO_UPDATE=false`, OSV-Scanner's cached
    database, and the bindings of the runner-kept data. A `none` or `volume` runner gets the manifest's arguments, byte
    for byte; a job that needs the scanner database volume is never given to a `cache` runner (routing), and is a
    defect here.

    Raises `ms.ManualScanError` with today's sentence for every refusal `_submit` makes while it builds and checks the
    Job (a frozen profile gone or changed, a login gone, no API document, a refused scanner or data source, a manifest
    that breaks the isolation rules): the caller fails the job the way `_submit` does. Raises `PlanError` for a defect.
    The returned dict holds secrets: log, store or audit none of it.
    """
    from services import dast_login_service
    from services import scan_runner_service as runner
    tasks = list(job.tasks)
    dast = k8s.is_dast_job(job)
    zap_image_ref = None
    # Part 3.1: a runner that runs ZAP from its own image (`runner_keeps_zap_image`) is not asked for the setting; its
    # answer is rendered with a placeholder and says `images.zap: null`.
    own_zap_image = dast and runner_keeps_zap_image((runner_info or {}).get(protocol.INFO_EXECUTOR))
    if dast:
        clone = {'username': None, 'ca_pem': None, 'uri': None}
        zap_image_ref = PLACEHOLDER_ZAP_IMAGE if own_zap_image else k8s.zap_image(settings)
    else:
        clone = runner.clone_options(job)
    sandbox, registry_data = runner._build_sandbox_for(job, settings)
    image_registry, image_registry_data = runner._image_registry_for(job, settings)
    registry_ca_secret, registry_ca_data = runner._registry_ca_for(job, sandbox, image_registry)
    dast_login_data = dast_login_service.dispatch_material(session, job) if dast else None
    dast_login = k8s.dast_login_plan(job, job.attempt) if dast_login_data is not None else None
    dast_spec, dast_spec_data = runner._dast_spec_for(job) if dast else (None, None)

    # Part 4.2a: the two plain values once, the manifest from them (`render_manifest`), the pod from the plan.
    plan_inputs = render_inputs(job, tasks, settings=settings, clone_username=clone['username'],
                                clone_ca=bool(clone['ca_pem']), clone_auth_scheme=clone_auth_scheme,
                                clone_uri=clone['uri'], registry_ca_secret=registry_ca_secret,
                                own_zap_image=own_zap_image)
    manifest = render.render_job_manifest(*plan_inputs)
    # The check takes its names from the plan and cluster value the manifest was rendered from (`admission_violations_for`,
    # the one derivation the direct path and the Kubernetes runner use too), not from a second reading of the job.
    violations = k8s.admission_violations_for(manifest, *plan_inputs)
    if violations:
        # Today's sentence (and msgid) for a manifest that breaks the isolation rules: the job fails the same way.
        raise ms.ManualScanConflict(
            N_('The scan Job was not submitted: its manifest breaks the runner security rules (%(violations)s).'),
            violations='; '.join(violations))

    secret_data = {k8s.callback_secret_name(job.id, job.attempt): {protocol.CREDENTIAL_TOKEN_FILE: callback_token}}
    if not dast:
        secret_data[k8s.clone_secret_name(job.id, job.attempt)] = k8s.clone_secret_data(clone_token,
                                                                                       ca_pem=clone['ca_pem'])
    if sandbox and sandbox['secret_name'] and registry_data is not None:
        secret_data[sandbox['secret_name']] = registry_data
    if image_registry is not None and image_registry_data is not None:
        secret_data[image_registry['secret_name']] = image_registry_data
    if registry_ca_secret and registry_ca_data is not None:
        secret_data[registry_ca_secret] = registry_ca_data
    if dast_login is not None:
        secret_data[dast_login['secret_name']] = dast_login_data
    config_map_data = {dast_spec['config_map']: dast_spec_data} if dast_spec else {}

    if runner_scanner_data(runner_info) == protocol.SCANNER_DATA_CACHE:
        manifest = apply_cache_mode(manifest)
    parts = plan_from_manifest(manifest, secret_data=secret_data, config_map_data=config_map_data,
                               zap_image=zap_image_ref, build_image=sandbox['image'] if sandbox else None)
    if contract is None:
        contract = (runner_info or {}).get(protocol.INFO_CONTRACT)
    answer = {
        protocol.JOB_ID: job.id,
        protocol.JOB_TOKEN: callback_token,
        protocol.JOB_ATTEMPT: job.attempt,
        protocol.JOB_CONTRACT: contract if contract is not None else protocol.CONTRACT,
        protocol.JOB_INFO: _job_info(job),
        protocol.JOB_RUNNER_INFO: {protocol.RUNNER_INFO_TIMEOUT: parts['timeout'],
                                   protocol.RUNNER_INFO_TRACE_INTERVAL: protocol.TRACE_UPDATE_INTERVAL_SECONDS,
                                   protocol.RUNNER_INFO_KEEPALIVE: protocol.KEEPALIVE_SECONDS},
        protocol.JOB_STEPS: parts['steps'],
        protocol.JOB_CREDENTIALS: parts['credentials'],
        protocol.JOB_VOLUMES: parts['volumes'],
        protocol.JOB_FILES: parts['files'],
        protocol.JOB_IMAGES: {protocol.IMAGE_ZAP: None if own_zap_image else zap_image_ref,
                              protocol.IMAGE_BUILD: sandbox['image'] if sandbox else None},
    }
    # Part 4.2a: what a Kubernetes executor needs besides, to render this Job byte for byte (no secret value).
    pod = kubernetes_pod(runner_info, plan_inputs[0], parts['steps'])
    if pod is not None:
        answer[protocol.JOB_POD] = pod
    return answer
