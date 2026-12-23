"""The Kubernetes executor's own check of a job answer (RUNNER-01 part 4.2b, design 6.4 and 9.1), before anything is
created in the cluster.

The runner trusts the dashboard to say what runs, and still applies its own rules (9.1): a step whose command it does
not know, an image that is not pinned by its digest, a volume or Secret the runner was not configured with, a label
that would hide the Job from its runner, an upload step that names its own dashboard address. Then the Job is rendered
from the answer and the runner's configuration (`render.plan_from_answer`, `render.render_job_manifest`), and the
renderer's isolation rules (`render.admission_violations_for`: the scanner database volume only through its five
read-only `subPath`s, a read-only claim, every container image pinned, each credential only where it belongs) check the
Job it is about to create, with the names it was rendered from. One failed rule refuses the job (`runner_refused`) and
nothing is created.

`violations(answer, settings, runner_id)` lists what is wrong (fixed sentences that may name a volume, a step or a
label, never a value of a credential); `prepare(...)` returns the `Prepared` attempt or raises `Refusal`.
"""
import logging

from ... import protocol
from ..base import Refusal
from . import render
from .cluster import LABEL_RUNNER

log = logging.getLogger('runner_agent.executors.kubernetes')

#: Labels a job answer may not set on the pod: the four base labels and the runner's own (`render.job_labels` puts the
#: plan's labels after them, so the plan's value would win).
RESERVED_LABELS = frozenset((render.LABEL_MANAGED_BY, render.LABEL_COMPONENT, render.LABEL_JOB_ID, render.LABEL_ATTEMPT,
                             LABEL_RUNNER))
#: The one step command that may mount each of these credentials.
CREDENTIAL_OWNERS = {protocol.CREDENTIAL_CLONE: protocol.COMMAND_CHECKOUT,
                     protocol.CREDENTIAL_CALLBACK: protocol.COMMAND_UPLOAD_REPORT}


class Prepared:
    """One attempt, checked: the plan, the cluster value (with the attempt's names), the Job, the attempt's Secrets
    (`[(name, data, type)]`, holding secrets: never logged) and ConfigMaps (`[(name, data)]`), and the labels every
    object of the attempt carries."""

    __slots__ = ('job_id', 'attempt', 'plan', 'cluster', 'manifest', 'secrets', 'config_maps', 'labels', 'step_names')

    def __init__(self, job_id, attempt, plan, cluster, manifest, secrets, config_maps, labels, step_names):
        self.job_id = job_id
        self.attempt = attempt
        self.plan = plan
        self.cluster = cluster
        self.manifest = manifest
        self.secrets = secrets
        self.config_maps = config_maps
        self.labels = labels
        self.step_names = step_names

    @property
    def job_name(self):
        return self.manifest['metadata']['name']

    @property
    def namespace(self):
        return self.manifest['metadata']['namespace']

    def __repr__(self):
        return f'<attempt {self.job_id}/{self.attempt}>'


def _credential_owner_rules(steps, pod, volumes):
    """The clone credential is the checkout's alone and the callback credential the upload's alone (protocol 4.3, as
    the in-process executor holds them): no other step mounts their volumes."""
    problems = []
    owned = {}
    for volume in volumes:
        if isinstance(volume, dict) and volume.get('type') == render.VOLUME_CREDENTIAL \
                and volume.get('credential') in CREDENTIAL_OWNERS:
            owned[volume.get('name')] = volume['credential']
    commands = {step.get(protocol.STEP_NAME): step.get(protocol.STEP_COMMAND) for step in steps
                if isinstance(step, dict)}
    for entry in (pod.get(protocol.POD_STEPS) if isinstance(pod, dict) else None) or []:
        if not isinstance(entry, dict):
            continue
        name = entry.get(protocol.POD_STEP_NAME)
        mounts = entry.get(protocol.POD_STEP_MOUNTS)
        for mount in mounts if isinstance(mounts, list) else []:
            credential = owned.get(mount.get('volume')) if isinstance(mount, dict) else None
            if credential is not None and commands.get(name) != CREDENTIAL_OWNERS[credential]:
                problems.append(f'step {name!r}: the {credential} credential belongs to another step')
    return problems


def _answer_rules(answer, settings):
    """The runner's own rules on the answer as it came (before anything is rendered)."""
    problems = []
    steps = answer.get(protocol.JOB_STEPS)
    if not isinstance(steps, list) or not steps:
        return ['the job answer has no steps']
    for step in steps:
        if not isinstance(step, dict):
            problems.append('a step is not an object')
            continue
        name = step.get(protocol.STEP_NAME)
        command = step.get(protocol.STEP_COMMAND)
        image = step.get(protocol.STEP_IMAGE)
        if command not in protocol.STEP_COMMANDS or command not in render.COMMANDS:
            problems.append(f'step {name!r}: unknown command')
            continue
        if image not in protocol.STEP_IMAGES or (command, image) not in render.ENTRYPOINTS:
            problems.append(f'step {name!r}: command {command} does not run in image {image!r}')
        args = step.get(protocol.STEP_ARGS)
        if not isinstance(args, list):
            problems.append(f'step {name!r}: arguments are not a list')
        elif command == protocol.COMMAND_UPLOAD_REPORT and protocol.UPLOAD_CALLBACK_FLAG in [str(a) for a in args]:
            # 9.6: the uploader's dashboard address is the runner's own, never the answer's.
            problems.append(f'step {name!r}: the upload step names a dashboard address')
    images = answer.get(protocol.JOB_IMAGES) or {}
    if not isinstance(images, dict):
        problems.append('images is not an object')
        images = {}
    for role in (protocol.IMAGE_ZAP, protocol.IMAGE_BUILD):
        ref = images.get(role)
        if ref is not None and not render.build_image_pinned(ref):
            problems.append(f'the {role} image is not pinned by its digest')
    pod = answer.get(protocol.JOB_POD)
    labels = pod.get(protocol.POD_LABELS) if isinstance(pod, dict) else None
    if labels is not None and not isinstance(labels, dict):
        problems.append('the pod labels are not an object')
    elif labels:
        for key in sorted(set(labels) & RESERVED_LABELS):
            problems.append(f'the job sets the label {key}, which is the runner\'s')
    volumes = pod.get(protocol.POD_VOLUMES) if isinstance(pod, dict) else None
    if not isinstance(volumes, list):
        problems.append('the pod has no volume list')
        volumes = []
    problems += _credential_owner_rules(steps, pod, volumes)
    configured = settings.provided_sources()
    for volume in volumes:
        if not isinstance(volume, dict) or volume.get('type') != render.VOLUME_PROVIDED:
            continue
        name = volume.get('name')
        source = volume.get('source') if isinstance(volume.get('source'), dict) else {}
        expected = configured.get(name)
        if expected is None:
            problems.append(f'volume {name!r}: this runner supplies no such volume')
        elif (source.get('kind'), source.get('name')) != expected:
            problems.append(f'volume {name!r}: not the {expected[0]} this runner is configured with')
        elif name == render.SCANNER_DB_VOLUME_NAME and volume.get('read_only') is not True:
            problems.append(f'volume {name!r}: the claim is not read-only')
    return problems


def _render(answer, settings, runner_id):
    """(Prepared, []) or (None, [problem])."""
    try:
        plan = render.plan_from_answer(answer)
        names = render.attempt_object_names(answer)
        cluster = dict(settings.cluster_value(runner_id), **names)
        manifest = render.render_job_manifest(plan, cluster)
        secret_data = render.credential_secret_data(answer)
        config_map_data = render.file_config_map_data(answer)
    except render.RenderError as exc:
        # The renderer's sentence names a volume, a step or a key, never a value of the answer.
        return None, [f'the Job cannot be rendered: {exc}']
    except (TypeError, ValueError, AttributeError, KeyError) as exc:
        return None, [f'the Job cannot be rendered ({type(exc).__name__})']
    labels = render.job_labels(plan['job_id'], plan['attempt'], cluster['extra_labels'])
    secrets = []
    for credential, secret_name in names['secret_names'].items():
        secrets.append((secret_name, secret_data.get(credential, {}), render.credential_secret_type(credential)))
    config_maps = [(config_map_name, config_map_data.get(file_name, {}))
                   for file_name, config_map_name in names['config_map_names'].items()]
    prepared = Prepared(plan['job_id'], plan['attempt'], plan, cluster, manifest, secrets, config_maps, labels,
                        [step['name'] for step in plan['steps']])
    return prepared, []


def _check(answer, settings, runner_id):
    """(Prepared, []) when the Job may be created, else (None, [problem, ...])."""
    if not isinstance(answer, dict) or not isinstance(answer.get(protocol.JOB_POD), dict):
        return None, ['the job answer has no pod (it is not for a Kubernetes runner)']
    try:
        problems = _answer_rules(answer, settings)
    except (TypeError, ValueError, AttributeError, KeyError) as exc:
        problems = [f'the job answer cannot be read ({type(exc).__name__})']
    if problems:
        return None, problems
    prepared, problems = _render(answer, settings, runner_id)
    if problems:
        return None, problems
    problems = render.admission_violations_for(prepared.manifest, prepared.plan, prepared.cluster)
    return (None, problems) if problems else (prepared, [])


def violations(answer, settings, runner_id):
    """Everything this runner refuses in the answer, as sentences; [] when the Job may be created."""
    return _check(answer, settings, runner_id)[1]


def prepare(answer, settings, runner_id):
    """The checked attempt, or Refusal(`runner_refused`) with the problems logged (no secret is in them)."""
    prepared, problems = _check(answer, settings, runner_id)
    if prepared is not None:
        return prepared
    job_id = answer.get(protocol.JOB_ID) if isinstance(answer, dict) else None
    log.error('Job %s: refused by the kubernetes executor: %s', job_id if isinstance(job_id, int) else '?',
              '; '.join(problems)[:2000])
    raise Refusal(protocol.REASON_RUNNER_REFUSED)
