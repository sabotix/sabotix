"""A scan pod that can never start, on the direct path (MS-DIRECT-STUCK-01).

The direct path (the dashboard creates the Kubernetes Job) used to watch only the Job's phase, so a pod waiting in
`InvalidImageName`, `CreateContainerConfigError`, `ImagePullBackOff` or `Unschedulable` stayed "active" until the
Job's own time limit and held its Environment's slot all that time. A pull runner's Kubernetes executor ends such an
attempt early (RUNNER-01 F9, `STUCK_WAITING` in `scan-runner/runner_agent/executors/kubernetes/executor.py`); this
module is the same rule for the dashboard's own reconciliation (`scan_runner_service.reconcile_job`).

Two copies of the table, on purpose: `scan-runner/` is built into its own image and uses only the standard library,
so it cannot import this module, and this module does not import the runner. `tests/test_ms_direct_stuck_pod.py`
holds the two tables, the thresholds and `scan_diagnostics_service.RUNNER_STUCK_REASONS` equal.

How long a pod has waited is read from the cluster's own timestamps, not from a column and not from the first time a
sweep saw it (the sweep runs once a minute; a restart of the dashboard must not start the clock again):

* an unschedulable pod: `lastTransitionTime` of its `PodScheduled` condition (`False`, reason `Unschedulable`);
* a container: the later of the moment the kubelet took the pod (`status.startTime`, else the time the pod was
  scheduled, else created) and the moment the last container of the pod that has ended finished (`finishedAt`), because
  the kubelet pulls and configures the containers one after the other and a later one starts waiting only when the
  one before it is done.

A pod whose time cannot be read is not ended early. Only the fixed words of `STUCK_WAITING` are matched, whole; the
kubelet's message and any other word are never read into a sentence.
"""
import logging
import re
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

#: The waiting reasons a direct job gives up on, with the group they count in and the seconds a wait must last. The
#: same table as `STUCK_WAITING` of the runner's Kubernetes executor, with the reasons given there.
#: `ContainerCreating` and `PodInitializing`, which an image pull passes through however long it takes, never count.
STUCK_WAITING = {
    'InvalidImageName': ('invalid-image', 0),
    'ErrImageNeverPull': ('never-pull', 0),
    'CreateContainerConfigError': ('container-config', 120),
    'ErrImagePull': ('image-pull', 600),
    'ImagePullBackOff': ('image-pull', 600),
}
#: The pod's `PodScheduled` condition `False` with this reason, for `UNSCHEDULABLE_SECONDS`.
UNSCHEDULABLE = 'Unschedulable'
UNSCHEDULABLE_SECONDS = 600

#: A container name the manifest builder can have written (a DNS label): anything else is not put in a sentence.
_CONTAINER_NAME = re.compile(r'\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')


def parse_time(value):
    """A Kubernetes RFC 3339 time as an aware UTC datetime; None when it is missing or unreadable."""
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _pod_taken_at(pod):
    """When the kubelet took the pod: `status.startTime`, else when it was scheduled, else when it was created."""
    status = pod.get('status') or {}
    taken = parse_time(status.get('startTime'))
    if taken is not None:
        return taken
    for condition in status.get('conditions') or []:
        if isinstance(condition, dict) and condition.get('type') == 'PodScheduled' and condition.get('status') == 'True':
            taken = parse_time(condition.get('lastTransitionTime'))
            if taken is not None:
                return taken
    return parse_time((pod.get('metadata') or {}).get('creationTimestamp'))


def _container_statuses(pod):
    status = pod.get('status') or {}
    return [entry for entry in list(status.get('initContainerStatuses') or []) + list(status.get('containerStatuses') or [])
            if isinstance(entry, dict)]


def _wait_began_at(pod):
    """When the next container of the pod could first have started: the later of `_pod_taken_at` and the last
    `finishedAt` of a container that has ended. None when neither is readable."""
    began = _pod_taken_at(pod)
    for entry in _container_statuses(pod):
        terminated = (entry.get('state') or {}).get('terminated')
        finished = parse_time(terminated.get('finishedAt')) if isinstance(terminated, dict) else None
        if finished is not None and (began is None or finished > began):
            began = finished
    return began


def stuck_wait(pod, now):
    """`(container or None, reason)` of the first wait of `pod` that has lasted its time at `now`, else None: the
    pod's `Unschedulable` for `UNSCHEDULABLE_SECONDS` (container None), then each container (init containers first) in
    a reason of `STUCK_WAITING` for that reason's seconds. `reason` is always a word of this module's table."""
    if not isinstance(pod, dict):
        return None
    for condition in (pod.get('status') or {}).get('conditions') or []:
        if isinstance(condition, dict) and condition.get('type') == 'PodScheduled' \
                and condition.get('status') == 'False' and condition.get('reason') == UNSCHEDULABLE:
            since = parse_time(condition.get('lastTransitionTime'))
            if since is not None and (now - since).total_seconds() >= UNSCHEDULABLE_SECONDS:
                return None, UNSCHEDULABLE
    began = None
    began_read = False
    for entry in _container_statuses(pod):
        name = entry.get('name')
        waiting = (entry.get('state') or {}).get('waiting')
        reason = waiting.get('reason') if isinstance(waiting, dict) else None
        if not isinstance(reason, str) or reason not in STUCK_WAITING:
            continue
        if not isinstance(name, str) or not _CONTAINER_NAME.match(name):
            continue
        seconds = STUCK_WAITING[reason][1]
        if seconds:
            if not began_read:
                began, began_read = _wait_began_at(pod), True
            if began is None or (now - began).total_seconds() < seconds:
                continue
        return name, reason
    return None


def stuck_failure(pod, now):
    """The `ContainerFailure` (`scan_diagnostics_service.waiting_failure`) of the wait `stuck_wait` found, with the
    direct path's own sentences; None when the pod is not stuck."""
    from services import scan_diagnostics_service as diagnostics
    found = stuck_wait(pod, now)
    if found is None:
        return None
    container, reason = found
    return diagnostics.waiting_failure(container or 'pod', reason, runner_job=False)
