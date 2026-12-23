"""The `kubernetes` executor (RUNNER-01 part 4.2b, design 6.4): a leased job runs as the Kubernetes Job the dashboard's
direct path creates today, byte for byte, but for one label: the runner's own (`secops.io/runner=<runner id>`).

For one job:
- `admit`: the answer is checked and the Job rendered from it and this runner's configuration (`admission.prepare`):
  no `pod`, an unknown command, an unpinned image, a volume or Secret this runner was not configured with, a label of
  the runner's own, or a Job the isolation rules refuse is `runner_refused`, and nothing is created.
- `start`: the attempt's Secrets (each credential volume's, with the keys and type its volume names; a credential the
  answer does not carry, because no step mounts it, gets an empty Secret) and ConfigMap are written with the attempt's
  labels and the runner's, then the Job is created. A Job of the same name that carries this attempt's and this
  runner's labels is adopted (a lost answer to an earlier create); any other is refused before anything is written.
  What `start` wrote is deleted again when it fails.
- `poll` (at most every OBSERVE_SECONDS; between, it answers `running` without a call): the Job and its pod are read;
  each container's state becomes its step's stage record (started, finished, exit code, the container's reason) and its
  image digest the step's image; each started container's log is read with its line times, from where the last read
  ended (a log is read from the second of its last line on, and the lines already sent are skipped by their time), and
  goes to the trace. A complete Job is `success`; a failed one `failed` (`timeout` when its deadline ran out, else
  `step_failed`); a Job that disappeared, or a cluster that did not answer for API_FAILURES_TOLERATED observations in a
  row, `executor_error`. The last log lines are read before the end is reported. A pod that cannot start (part 4.4a,
  finding F9: a step's container waiting in a reason of STUCK_WAITING for its time, or the pod unschedulable for
  UNSCHEDULABLE_SECONDS) is `executor_error` too: the runner's log names the step, the reason and the cut message, the
  step's trace gets a fixed line, the Job is deleted as by `cancel`, and for an unschedulable pod the attempt's first
  step's stage record gets the reason word `Unschedulable` (no container carries it; no scheduler text goes in).
- `cancel`: the Job is deleted with its pods first (`Foreground`), and `cancel` returns only once a read of the Job
  answers that it is gone. Not seen gone within CANCEL_CONFIRM_SECONDS, it raises CancelUnconfirmed, and the agent then
  does not report `cancelled` (design 4.8: a runner that never confirms keeps the job's slot until its lease runs out).
- `cleanup`: the attempt's Secrets and ConfigMap are deleted (the direct path deletes a terminal job's Secrets too; the
  dashboard deletes nothing a runner created). A finished Job stays for its TTL, readable with kubectl; a Job not seen
  finished (dropped, cancel unconfirmed, the cluster lost) is deleted. What cannot be deleted now is tried again before
  the next job and at the next start.
- `reap_orphans` (at start, once the runner id is known and the runner lock is held; never without the lock): every
  Job, Secret and ConfigMap with the two base labels and this runner's label is deleted: an earlier process of this
  runner left it, and holds no lease for it any more (a restarted runner does not take its jobs back; the dashboard
  retries them when their lease runs out). Nothing without the runner's label is touched: not another runner's objects,
  not the direct path's, not the scanner data updater's CronJob or its Jobs. Secrets and ConfigMaps are deleted by
  label (`deletecollection`), so the runner needs no right to read a Secret. It is the only `deletecollection` call:
  the attempt's own Secrets and ConfigMap are deleted by name (`cleanup`).

One runner registration runs as one process in a namespace (Deployment `replicas: 1`, `strategy: Recreate`), and the
runner lock makes sure of it (part 4.4a, finding F1; `lease.py`): a Lease per runner id, taken before the orphan
clean-up and before the first job request (`acquire_runner_lock`), renewed in a thread of its own while the process
runs, and released on a clean stop after the last job ended (`release_runner_lock`). A second process of the same
runner id (the replacement of a deleted, drained or evicted pod, or a second Deployment by mistake) waits for it, so
its clean-up never deletes a Job the first one still runs. A holder that could not renew the lock for
`lease.RENEW_DEADLINE_SECONDS` asks for no job and creates no Job (`runner_lock_held`, `start`) until it renews it; one
that lost it to another process cleans up again once it holds it again.
"""
import logging
import os
import re
import shutil
import threading
import time
from datetime import datetime, timedelta

from ... import datacache, protocol
from ..base import Executor, Refusal, Status
from ..in_process import SCANNER_VERSION_ENV
from . import admission, render
from . import api as api_module
from . import lease as lease_module
from .lease import RunnerLease, holder_identity
from .api import ApiError, InClusterTransport, KubernetesApi, LOG_READ_MAX_BYTES, job_condition, job_phase, \
    label_selector
from .cluster import LABEL_RUNNER, ClusterSettings

log = logging.getLogger('runner_agent.executors.kubernetes')

NAME = protocol.EXECUTOR_KUBERNETES
#: The job tags this executor serves (routing reads the runner's tags through them): a DAST job runs ZAP from the job's
#: own ZAP image, and the build sandbox runs as an init container of the pod (7.3), as on the direct path.
TAGS_SUPPORTED = ('build-sandbox', 'dast')
#: ZAP is not in the runner image: a DAST job names its own pinned ZAP image (`images.zap`). Announced with this word
#: in place of a version.
ZAP_VERSION_WORD = 'job image'

#: `poll` asks the cluster at most this often (the agent calls it every second).
OBSERVE_SECONDS = 2
#: Observations in a row that got no answer from the API server before the job is given up (`executor_error`).
API_FAILURES_TOLERATED = 30
#: How long `cancel` waits to see the Job gone, and how often it looks. Below half the lease (120 s), so the
#: confirmation still renews it.
CANCEL_CONFIRM_SECONDS = 60
CANCEL_POLL_SECONDS = 1
#: Log reads per container in one observation, and in the last one (64 reads of 64 KiB is the 4 MiB stage limit).
LOG_READS_PER_OBSERVATION = 8
LOG_READS_FINAL = 64
#: A log answer this close to the read limit was cut by it: there is more to read.
_LOG_FULL_MARGIN = 4
#: Waiting reasons that say nothing a person needs (every container passes through them).
QUIET_WAITING_REASONS = frozenset(('ContainerCreating', 'PodInitializing'))
#: Prefixes a container runtime puts before an image digest (`imageID`).
IMAGE_ID_PREFIXES = ('docker-pullable://', 'docker://')
#: The line put in a step's trace when log lines could not be read (more than one read holds within one second).
LOG_GAP_NOTICE = 'Some log lines of this step could not be read: more than one read of them fell within one second.'
LINE_CUT_MARK = ' [line cut]'

#: Part 4.4a, finding F9: a pod that can never start. A step whose container stays in one of these waiting reasons (or
#: a pod the scheduler keeps refusing, UNSCHEDULABLE) for the given seconds fails the attempt with `executor_error`, and
#: its Job is deleted, instead of holding the Environment's slot until the Job's deadline. Constants, not settings. The
#: time counts on this process's monotonic clock from the first observation that saw the reason's group, and starts
#: again when the container leaves the group. The pod read is the `list` of pods `poll` makes anyway (no other right).
#: `ContainerCreating` and `PodInitializing`, which an image pull passes through however long it takes, never count.
STUCK_WAITING = {
    # The image reference cannot be parsed: the kubelet never pulls it, and nothing in the attempt changes the spec.
    'InvalidImageName': ('invalid-image', 0),
    # `imagePullPolicy: Never` and the image is not on the node: nothing in the attempt puts it there.
    'ErrImageNeverPull': ('never-pull', 0),
    # A subPath missing on the read-only scanner data claim (F9), a Secret or ConfigMap key missing, a security context
    # the image cannot meet. The kubelet retries, and a Secret written just before the Job can reach its cache a little
    # late; two minutes covers that many times over, and a missing directory of a read-only claim does not appear in it.
    'CreateContainerConfigError': ('container-config', 120),
    # A pull that failed (registry down, a refused or missing login, a rate limit, a missing tag) and its back-off: one
    # group, because the kubelet switches between the two words. It retries with a back-off doubling up to 5 minutes,
    # so ten minutes is about six attempts, enough for a registry that comes back; a slow pull of a big image is
    # `ContainerCreating`/`PodInitializing` (a first pull of 1.2 GB took 39 s in the acceptance) and is not counted.
    'ErrImagePull': ('image-pull', 600),
    'ImagePullBackOff': ('image-pull', 600),
}
#: The pod's `PodScheduled` condition `False` with this reason: no node takes it (requests larger than every node, a
#: claim that does not exist, a node selector nothing matches) or none has room now. Ten minutes leaves time for a node
#: to free up or an autoscaler to add one; a pod that does not fit any node never resolves.
UNSCHEDULABLE = 'Unschedulable'
UNSCHEDULABLE_SECONDS = 600
#: The kubelet's or scheduler's message can name paths, volumes, nodes and images: the runner's own log gets this many
#: characters of it, on one line; the trace and the dashboard never get it.
WAITING_MESSAGE_LOG_CHARS = 200
#: The trace line of the step that could not start (the reason is a word of STUCK_WAITING or UNSCHEDULABLE).
STUCK_TRACE_LINE = 'The runner stopped this job: this step could not start ({reason}) for {seconds} seconds.'

_STAMP = re.compile(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z ')


class CancelUnconfirmed(Exception):
    """The Job was not seen gone within CANCEL_CONFIRM_SECONDS (the agent does not report `cancelled`)."""


class RunnerLockNotHeld(Exception):
    """`start` found that this process does not hold the runner lock (or could not renew it in time): no Job is created,
    and the agent reports the job `failed`/`executor_error`."""


def _warn_proxy(name):
    log.warning('%s is not passed to the scan Job: the proxy address carries a login (a Job spec is not a Secret).', name)


def _next_second(second):
    return (datetime.strptime(second, '%Y-%m-%dT%H:%M:%S') + timedelta(seconds=1)).strftime('%Y-%m-%dT%H:%M:%S')


class _LogCursor:
    """Where one container's log was read to: the time of the last line sent (second, nanoseconds) and how many lines
    with exactly that time were sent. A read starts at that second; lines up to that time are skipped."""

    __slots__ = ('second', 'nanos', 'count', 'done')

    def __init__(self):
        self.second = None
        self.nanos = -1
        self.count = 0
        self.done = False

    def since(self):
        return None if self.second is None else self.second + 'Z'

    def skip_second(self):
        """Give up the rest of the current second (a read cannot get past it)."""
        self.second = _next_second(self.second) if self.second else None
        self.nanos = -1
        self.count = 0

    def take(self, lines):
        """The lines not sent before, in order; the cursor moves past them."""
        out = []
        skip = self.count
        for line in lines:
            match = _STAMP.match(line)
            if match is None:
                out.append(line)
                continue
            key = (match.group(1), int((match.group(2) or '0').ljust(9, '0')))
            mine = (self.second, self.nanos) if self.second is not None else None
            if mine is None or key > mine:
                self.second, self.nanos = key
                self.count = 1
                skip = 0
                out.append(line)
            elif key == mine:
                if skip > 0:
                    skip -= 1
                    continue
                self.count += 1
                out.append(line)
        return out


class _Handle:
    __slots__ = ('prepared', 'sink', 'cursors', 'final', 'job_terminal', 'job_gone', 'failures', 'next_observe',
                 'waiting')

    def __init__(self, prepared, sink):
        self.prepared = prepared
        self.sink = sink
        self.cursors = {}
        #: The Status once the Job ended (poll answers it from then on).
        self.final = None
        #: The Job was seen complete, failed or gone (a finished Job is left to its TTL).
        self.job_terminal = False
        #: `cancel` saw the Job gone.
        self.job_gone = False
        self.failures = 0
        self.next_observe = float('-inf')
        #: F9: {(step or None for the pod, group): first monotonic time seen} of the waits that count (STUCK_WAITING).
        self.waiting = {}

    def __repr__(self):
        return f'<kubernetes job {self.prepared.job_name}>'


class KubernetesExecutor(Executor):
    name = NAME

    def __init__(self, options=None, runner=None, *, transport=None, environ=None, clock=time.monotonic,
                 sleep=time.sleep, renew_in_thread=True):
        environ = os.environ if environ is None else environ
        self.settings = ClusterSettings(options, runner_url=getattr(runner, 'url', None), environ=environ,
                                        warn=_warn_proxy)
        self.api = KubernetesApi(self.settings.namespace,
                                 transport if transport is not None else InClusterTransport(environ))
        self.environ = dict(environ)
        self.runner_id = None
        self._clock = clock
        self._sleep = sleep
        #: (kind, name) of attempt objects a delete did not reach; tried again before each job and at start.
        self._leftovers = []
        #: The runner lock (`lease.RunnerLease`), from `acquire_runner_lock` on; renewed by a thread of its own unless
        #: `renew_in_thread` is false (tests drive `lease.step()` themselves).
        self.lease = None
        self._renew_in_thread = renew_in_thread
        self._renewal = None
        self._renewal_stop = threading.Event()
        #: The lease's `acquisitions` the last orphan clean-up ran for (a lock taken again is cleaned up after again).
        self._reaped_for = 0

    # -- identity -------------------------------------------------------------------------------------------------------

    def bind(self, runner_id):
        if isinstance(runner_id, bool) or not isinstance(runner_id, int) or runner_id <= 0:
            log.error('The dashboard did not give this runner an id; the kubernetes executor takes no job.')
            self.runner_id = None
            return
        self.runner_id = runner_id

    # -- the runner lock (part 4.4a, finding F1) ------------------------------------------------------------------------

    def acquire_runner_lock(self, should_stop):
        """Take the runner's Lease, waiting while another live process holds it; then renew it in a thread of its own.
        True once held; False when `should_stop()` turned true first. Without a runner id there is nothing to lock (every
        job is refused then) and the answer is True at once."""
        if self.runner_id is None:
            return True
        if self.lease is None:
            self.lease = RunnerLease(self.api, self.runner_id, holder_identity(self.environ), clock=self._clock,
                                     namespace=self.settings.namespace)
        while not should_stop():
            delay = self.lease.step()
            if self.lease.held():
                self._start_renewal(delay)
                return True
            end = self._clock() + delay
            while not should_stop() and self._clock() < end:
                self._sleep(min(1.0, max(0.0, end - self._clock())))
        return False

    def runner_lock_held(self):
        """Whether the runner may ask for a job now: the lock is held and was renewed in time. A lock taken again after
        it was lost is cleaned up after first (another process may have left Jobs behind). The agent asks this only
        between jobs."""
        if self.runner_id is None:
            return True
        if self.lease is None or not self.lease.held():
            return False
        if self.lease.acquisitions > self._reaped_for:
            self.reap_orphans()
        return self.lease.held()

    def release_runner_lock(self):
        """On a clean stop, after the last job ended: stop renewing and give the Lease up."""
        self._renewal_stop.set()
        thread, self._renewal = self._renewal, None
        if thread is not None:
            thread.join(lease_module.RENEW_INTERVAL_SECONDS + api_module.REQUEST_TIMEOUT_SECONDS)
        if self.lease is not None:
            self.lease.release()

    def _start_renewal(self, delay):
        if not self._renew_in_thread or self._renewal is not None:
            return
        self._renewal_stop.clear()
        thread = threading.Thread(target=self._renew_loop, args=(delay,), name='runner-lock', daemon=True)
        self._renewal = thread
        thread.start()

    def _renew_loop(self, delay):
        while not self._renewal_stop.wait(delay):
            try:
                delay = self.lease.step()
            except Exception:  # the lock's own failure must not end the renewals; held() turns false by itself
                log.exception('Renewing the runner lock failed.')
                delay = lease_module.RETRY_SECONDS

    def _require_lock(self, job_id):
        if self.lease is None or not self.lease.held():
            log.error('Job %s: this process does not hold the runner lock (or could not renew it in time); no Job is '
                      'created.', job_id)
            raise RunnerLockNotHeld('The runner lock is not held.')

    def _runner_labels(self):
        return {render.LABEL_MANAGED_BY: render.MANAGED_BY_VALUE, render.LABEL_COMPONENT: render.COMPONENT_VALUE,
                LABEL_RUNNER: str(self.runner_id)}

    # -- features -------------------------------------------------------------------------------------------------------

    def features(self):
        """The scanners of the runner image (the scan Job runs the same image: the runner's own `image` setting), ZAP
        (from each DAST job's own image), the two job tags, `scanner_data` `volume` or `none` (never `cache`), the
        volumes this runner supplies, and `pod` isolation."""
        path = self.environ.get('PATH', os.defpath)
        scanners = {}
        for scanner, (binary, version_env) in SCANNER_VERSION_ENV.items():
            present = (os.path.isfile(binary) and os.access(binary, os.X_OK)) if os.path.isabs(binary) \
                else shutil.which(binary, path=path) is not None
            if present:
                scanners[scanner] = str(self.environ.get(version_env) or 'unknown')[:40]
        scanners[render.ZAP_SCANNER] = ZAP_VERSION_WORD
        features = {protocol.FEATURE_SCANNERS: scanners, protocol.FEATURE_TAGS_SUPPORTED: list(TAGS_SUPPORTED),
                    protocol.FEATURE_SCANNER_DATA: self.settings.scanner_data,
                    protocol.FEATURE_VOLUMES: self.settings.announced_volumes(),
                    protocol.FEATURE_ISOLATION: protocol.ISOLATION_POD}
        dates = self.scanner_data_dates()
        if dates:
            features[protocol.FEATURE_SCANNER_DATA_UPDATED] = dates
        return features

    def scanner_data_dates(self):
        """Part 4.3, `features.scanner_data_updated`. The data is the claim the scanner data updater CronJob fills, and
        this runner reads neither the CronJob (no right to) nor the claim's generations (it does not mount them). What
        it can know honestly is the updater's own record: when `scanner_data_status_dir` names the claim's `.state`
        directory mounted read-only in this pod, the times in its `status.json` (`datacache.updater_status_dates`). Without
        that mount, or with a file it cannot read, nothing is announced and the dashboard shows no age."""
        directory = getattr(self.settings, 'scanner_data_status_dir', None)
        if self.settings.scanner_data != protocol.SCANNER_DATA_VOLUME or not directory:
            return {}
        try:
            return datacache.announced(datacache.updater_status_dates(
                os.path.join(directory, os.path.basename(datacache.UPDATER_STATUS))))
        except Exception:  # nothing announced routes as before (F9): it must not take the features down
            log.warning('The age of the scanner data could not be read; none is announced.', exc_info=True)
            return {}

    # -- one job --------------------------------------------------------------------------------------------------------

    def _prepare(self, job):
        if self.runner_id is None:
            log.error('The kubernetes executor has no runner id (the runner was not verified); the job is refused.')
            raise Refusal(protocol.REASON_EXECUTOR_ERROR)
        return admission.prepare(job, self.settings, self.runner_id)

    def admit(self, job):
        self._prepare(job)

    def _ours(self, job_object, prepared):
        labels = ((job_object or {}).get('metadata') or {}).get('labels') or {}
        return (labels.get(render.LABEL_JOB_ID) == str(prepared.job_id)
                and labels.get(render.LABEL_ATTEMPT) == str(prepared.attempt)
                and labels.get(LABEL_RUNNER) == str(self.runner_id))

    def start(self, job, sink):
        prepared = self._prepare(job)
        self._require_lock(prepared.job_id)
        self._retry_leftovers()
        existing = self.api.get_job(prepared.job_name)
        if existing is not None and not self._ours(existing, prepared):
            log.error('Job %s: a Job named %s exists and is not this attempt\'s; nothing is created.', prepared.job_id,
                      prepared.job_name)
            raise Refusal(protocol.REASON_EXECUTOR_ERROR)
        written = []
        try:
            for name, data, secret_type in prepared.secrets:
                written.append(('secrets', name))
                self.api.apply_secret(render.render_secret(name, data, namespace=prepared.namespace,
                                                           labels=prepared.labels, secret_type=secret_type))
            for name, data in prepared.config_maps:
                written.append(('configmaps', name))
                self.api.apply_config_map(render.render_config_map(name, data, namespace=prepared.namespace,
                                                                   labels=prepared.labels))
            self._require_lock(prepared.job_id)     # again: the writes above may have taken a while
            job_object, adopted = self.api.create_job(prepared.manifest)
            if adopted and not self._ours(job_object, prepared):
                raise ApiError('Kubernetes API POST jobs: a Job of that name is not this attempt\'s.', status=409)
        except Exception:
            self._delete_objects(written)
            raise
        log.info('Job %s: %s Job %s in %s.', prepared.job_id, 'adopted the' if adopted else 'created the',
                 prepared.job_name, prepared.namespace)
        return _Handle(prepared, sink)

    def poll(self, handle):
        if handle.final is not None:
            return handle.final
        now = self._clock()
        if now < handle.next_observe:
            return Status.running()
        handle.next_observe = now + OBSERVE_SECONDS
        prepared = handle.prepared
        try:
            job_object = self.api.get_job(prepared.job_name)
            pods = self.api.list_pods(label_selector(prepared.labels))
        except ApiError as exc:
            handle.failures += 1
            log.warning('Job %s: %s', prepared.job_id, exc)
            if handle.failures >= API_FAILURES_TOLERATED:
                log.error('Job %s: the cluster did not answer %s times in a row; the job is given up.',
                          prepared.job_id, handle.failures)
                handle.final = Status.failed(protocol.REASON_EXECUTOR_ERROR)
                return handle.final
            return Status.running()
        handle.failures = 0
        phase = job_phase(job_object)
        terminal = phase in ('complete', 'failed', 'gone')
        pod = _newest(pods)
        if pod is not None:
            self._observe_pod(handle, pod, final=terminal)
        if not terminal:
            stuck = _stuck_wait(handle, pod, now)
            if stuck is not None:
                return self._fail_stuck(handle, pod, stuck)
            return Status.running()
        handle.job_terminal = True
        if phase == 'complete':
            handle.final = Status.success()
        elif phase == 'failed':
            deadline = (job_condition(job_object, 'Failed') or {}).get('reason') == 'DeadlineExceeded'
            handle.final = Status.failed(protocol.REASON_TIMEOUT if deadline else protocol.REASON_STEP_FAILED)
        else:
            log.error('Job %s: the Job %s disappeared before it ended.', prepared.job_id, prepared.job_name)
            handle.final = Status.failed(protocol.REASON_EXECUTOR_ERROR)
        return handle.final

    def _fail_stuck(self, handle, pod, stuck):
        """F9: a step that cannot start. The runner's log names the step, the reason and the cut message; the step's
        trace gets a fixed line; the earlier steps' logs are read to their end; the Job is deleted (its pods first) and
        the attempt is `failed`/`executor_error`. A delete not seen through is left to `cleanup`, which deletes a Job not
        seen finished or gone, and to the leftovers retried before the next job."""
        prepared = handle.prepared
        step, reason, message, waited = stuck
        log.error('Job %s: %s could not start (%s) for %s seconds; the attempt is failed and its Job %s deleted. %s',
                  prepared.job_id, f'step {step}' if step else 'the pod', reason, int(waited), prepared.job_name,
                  _one_line(message, WAITING_MESSAGE_LOG_CHARS))
        trace_step = step or next(iter(prepared.step_names), None)
        if trace_step:
            handle.sink.log(trace_step, [STUCK_TRACE_LINE.format(reason=reason, seconds=int(waited))])
        if step is None and reason == UNSCHEDULABLE and trace_step:
            # `Unschedulable` is a pod condition, not a container's waiting reason, so no container status carries it
            # (an unscheduled pod has none): the word, and nothing of the scheduler's message, goes into the stage
            # record of the attempt's first step, the way a waiting reason does, for the dashboard's fixed sentence. A
            # record with no times is merged like any other; an older dashboard reads the word as one it does not know.
            handle.sink.stage(trace_step, {'reason': UNSCHEDULABLE})
        if pod is not None:
            self._observe_pod(handle, pod, final=True)
        try:
            self.cancel(handle)
        except CancelUnconfirmed as exc:
            log.error('Job %s: %s', prepared.job_id, exc)
        handle.final = Status.failed(protocol.REASON_EXECUTOR_ERROR)
        return handle.final

    def cancel(self, handle):
        """Delete the Job (its pods first) and return once it is seen gone; CancelUnconfirmed otherwise."""
        prepared = handle.prepared
        deadline = self._clock() + CANCEL_CONFIRM_SECONDS
        deleted = False
        while True:
            try:
                if not deleted:
                    self.api.delete_job(prepared.job_name)
                    deleted = True
                job_object = self.api.get_job(prepared.job_name)
                if job_object is None:
                    handle.job_gone = True
                    log.info('Job %s: the Job %s is gone.', prepared.job_id, prepared.job_name)
                    return
                if not (job_object.get('metadata') or {}).get('deletionTimestamp'):
                    deleted = False             # the delete did not take: ask again
            except ApiError as exc:
                log.warning('Job %s: %s', prepared.job_id, exc)
            if self._clock() >= deadline:
                raise CancelUnconfirmed(f'The Job {prepared.job_name} was not seen gone within '
                                        f'{CANCEL_CONFIRM_SECONDS} seconds.')
            self._sleep(CANCEL_POLL_SECONDS)

    def cleanup(self, handle):
        prepared = handle.prepared
        objects = [('secrets', name) for name, _data, _type in prepared.secrets]
        objects += [('configmaps', name) for name, _data in prepared.config_maps]
        if not handle.job_terminal and not handle.job_gone:
            # Not seen finished: nothing may go on running for a job this runner no longer reports.
            objects.insert(0, ('jobs', prepared.job_name))
        self._delete_objects(objects)

    # -- start-up -------------------------------------------------------------------------------------------------------

    def reap_orphans(self):
        if self.runner_id is None:
            return
        if self.lease is None or not self.lease.held():
            # Another process of this runner may be running a Job: never clean up without the lock.
            log.error('Cleaning up after an earlier process skipped: this process does not hold the runner lock.')
            return
        self._reaped_for = self.lease.acquisitions
        selector = label_selector(self._runner_labels())
        try:
            jobs = self.api.list_jobs(selector)
        except ApiError as exc:
            log.warning('Cleaning up after an earlier process: %s', exc)
            jobs = []
        names = sorted(str((job.get('metadata') or {}).get('name') or '') for job in jobs)
        for name in names:
            if name:
                self._delete_objects([('jobs', name)])
        if names:
            log.info('Deleted %s Job(s) an earlier process of this runner left: %s.', len(names), ', '.join(names))
        for kind in ('secrets', 'configmaps'):
            try:
                self.api.delete_collection(kind, selector)
            except ApiError as exc:
                log.warning('Cleaning up after an earlier process: %s', exc)

    # -- helpers --------------------------------------------------------------------------------------------------------

    def _delete_objects(self, objects):
        for kind, name in objects:
            try:
                if kind == 'jobs':
                    self.api.delete_job(name)
                elif kind == 'secrets':
                    self.api.delete_secret(name)
                else:
                    self.api.delete_config_map(name)
            except ApiError as exc:
                log.warning('%s; it is deleted later.', exc)
                if (kind, name) not in self._leftovers:
                    self._leftovers.append((kind, name))

    def _retry_leftovers(self):
        pending, self._leftovers = self._leftovers, []
        self._delete_objects(pending)

    def _observe_pod(self, handle, pod, *, final):
        sink = handle.sink
        steps = set(handle.prepared.step_names)
        pod_name = (pod.get('metadata') or {}).get('name')
        status = pod.get('status') or {}
        statuses = list(status.get('initContainerStatuses') or []) + list(status.get('containerStatuses') or [])
        for container in statuses:
            name = container.get('name')
            if name not in steps:
                continue
            state = container.get('state') or {}
            record = _stage_record(state)
            if record:
                sink.stage(name, record)
            image = _image_ref(container.get('imageID'))
            if image:
                sink.image(name, image)
            if pod_name and ('running' in state or 'terminated' in state):
                self._read_logs(handle, pod_name, name, terminated='terminated' in state, final=final)

    def _read_logs(self, handle, pod_name, container, *, terminated, final):
        cursor = handle.cursors.setdefault((pod_name, container), _LogCursor())
        if cursor.done:
            return
        for _ in range(LOG_READS_FINAL if final else LOG_READS_PER_OBSERVATION):
            try:
                text = self.api.pod_log(pod_name, container, since_time=cursor.since(), limit_bytes=LOG_READ_MAX_BYTES)
            except ApiError as exc:
                log.warning('Job %s: %s', handle.prepared.job_id, exc)
                return
            if text is None:
                return
            full = len(text.encode('utf-8')) >= LOG_READ_MAX_BYTES - _LOG_FULL_MARGIN
            lines = text.split('\n')
            partial = lines.pop()               # '' when the answer ends with a line break
            if partial and not full:
                lines.append(partial)           # a last line without its line break
                partial = ''
            new = cursor.take(lines)
            if full and not new:
                # Nothing new fits in one read from this second: give the second up and say so.
                if partial and not lines:
                    new = cursor.take([partial + LINE_CUT_MARK])
                cursor.skip_second()
                new.append(LOG_GAP_NOTICE)
            if new:
                handle.sink.log(container, new)
            if not full:
                if terminated or final:
                    cursor.done = True
                return


def _newest(pods):
    """The pod created last (a Job with `backoffLimit: 0` has one; a replaced one is not read)."""
    best = None
    for pod in pods or []:
        stamp = str(((pod or {}).get('metadata') or {}).get('creationTimestamp') or '')
        if best is None or stamp >= best[0]:
            best = (stamp, pod)
    return None if best is None else best[1]


def _stage_record(state):
    """A step's stage record from its container's state: started, finished, exit code and the container's reason."""
    if 'terminated' in state:
        terminated = state.get('terminated') or {}
        record = {'started_at': terminated.get('startedAt'), 'finished_at': terminated.get('finishedAt'),
                  'reason': terminated.get('reason')}
        code = terminated.get('exitCode')
        if isinstance(code, int) and not isinstance(code, bool):
            record['exit_code'] = code
        return {key: value for key, value in record.items() if value is not None or key == 'reason'}
    if 'running' in state:
        return {'started_at': (state.get('running') or {}).get('startedAt'), 'reason': None}
    if 'waiting' in state:
        reason = (state.get('waiting') or {}).get('reason')
        if isinstance(reason, str) and reason and reason not in QUIET_WAITING_REASONS:
            return {'reason': reason}
    return {}


def _image_ref(image_id):
    if not isinstance(image_id, str):
        return None
    for prefix in IMAGE_ID_PREFIXES:
        if image_id.startswith(prefix):
            image_id = image_id[len(prefix):]
    return image_id if '@sha256:' in image_id else None


def _one_line(text, limit):
    """`text` on one line (every run of white space, line breaks included, one space), cut at `limit` characters."""
    if not isinstance(text, str):
        return ''
    return ' '.join(text.split())[:limit]


def _stuck_wait(handle, pod, now):
    """F9: `(step or None, reason, message, seconds waited)` of the first wait of `pod` that has lasted its time
    (STUCK_WAITING per container of a step; UNSCHEDULABLE for the pod), else None. Records in `handle.waiting` when each
    counted wait was first seen and forgets the waits no longer seen, so a wait that ends and comes back starts again."""
    seen = {}
    found = None
    if pod is not None:
        status = pod.get('status') or {}
        steps = set(handle.prepared.step_names)
        for condition in status.get('conditions') or []:
            if isinstance(condition, dict) and condition.get('type') == 'PodScheduled' \
                    and condition.get('status') == 'False' and condition.get('reason') == UNSCHEDULABLE:
                key = (None, UNSCHEDULABLE)
                seen[key] = handle.waiting.get(key, now)
                if found is None and now - seen[key] >= UNSCHEDULABLE_SECONDS:
                    found = (None, UNSCHEDULABLE, condition.get('message'), now - seen[key])
        statuses = list(status.get('initContainerStatuses') or []) + list(status.get('containerStatuses') or [])
        for container in statuses:
            if not isinstance(container, dict) or container.get('name') not in steps:
                continue
            waiting = (container.get('state') or {}).get('waiting')
            reason = waiting.get('reason') if isinstance(waiting, dict) else None
            if reason not in STUCK_WAITING:
                continue
            group, seconds = STUCK_WAITING[reason]
            key = (container['name'], group)
            seen[key] = handle.waiting.get(key, now)
            if found is None and now - seen[key] >= seconds:
                found = (container['name'], reason, waiting.get('message'), now - seen[key])
    handle.waiting = seen
    return found
