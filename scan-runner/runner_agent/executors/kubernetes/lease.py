"""The runner lock (RUNNER-01 part 4.4a, finding F1): one Kubernetes Lease (`coordination.k8s.io/v1`) per runner id, held
by the one process that may create, watch and delete this runner's Jobs, Secrets and ConfigMaps.

Why: the orphan clean-up at start deletes everything labelled `secops.io/runner=<id>`. A runner pod that is deleted,
drained or evicted gets its replacement at once, while it still finishes its scan within its grace period; without a
lock the replacement deleted that live Job (measured in 4.4a). With the lock, the replacement waits until the old
process released the Lease (after its job ended) or stopped renewing it, and only then cleans up and asks for work.

The rules, the usual leader lock of Kubernetes:
- Every write carries the resourceVersion it was based on, so of two processes that write at once one gets 409 and
  loses; nothing is decided from a read alone.
- A waiting process never compares the holder's `renewTime` with its own clock (the pods' clocks may differ). It notes
  on its own monotonic clock when it first saw the Lease as it is now (resourceVersion and holder), and takes it only
  when the Lease has not changed for LEASE_DURATION_SECONDS (or the Lease's own longer `leaseDurationSeconds`) since then,
  or when it has no holder (a clean release).
- The holder renews every RENEW_INTERVAL_SECONDS. It counts from the moment it *sent* its last successful renewal (a
  waiting process saw that renewal no earlier), and once RENEW_DEADLINE_SECONDS have passed without a successful one it
  stops asking for jobs and creates no Job (`held()` is false), at least LEASE_DURATION_SECONDS - RENEW_DEADLINE_SECONDS
  before anyone else may take the Lease. Its running job is not stopped: it goes on being watched and reported.
- A renewal that finds another holder (409, then a read) has lost the lock: no new job until this process takes it
  again; then the orphan clean-up runs again first (`KubernetesExecutor.runner_lock_held`).
- On a clean stop, after its job ended, the holder releases the Lease: no holder, `leaseDurationSeconds: 1`. A waiting
  process takes it at its next look (RETRY_SECONDS).

The durations are constants, not settings (nobody has a reason to tune them per installation):
- LEASE_DURATION_SECONDS = 60: the wait of a replacement after its holder died without releasing (SIGKILL, node lost).
  Below the dashboard's job lease (120 s, `protocol.RUNNER_LEASE_SECONDS`), so the killed attempt's retry finds the
  replacement ready to take it; six renewals long, so a few slow or failed calls do not lose it.
- RENEW_INTERVAL_SECONDS = 10: one small write every 10 s per runner.
- RENEW_DEADLINE_SECONDS = 40: the holder's own cut-off. The 20 s left to LEASE_DURATION_SECONDS are more than one API
  call may take (`api.REQUEST_TIMEOUT_SECONDS`, 15 s), so a Job create sent just before the cut-off has its answer
  before anyone else may take the Lease and clean up.
- RETRY_SECONDS = 5: how often a waiting process looks again, and how often a failed renewal is tried again. A clean
  release is taken within this, about one or two of the runner's job requests (`check_interval`, 3 s by default).
None of them depends on the job timeout or the pod's grace period: the holder renews for as long as its job runs (up to
the job timeout) and releases within its grace period (longer than the job timeout, draft `02-deployment.yaml`).

The holder's identity is the pod's name and a random part per process (a restarted container is a new holder and waits
like any other; its predecessor in the same pod is dead, so it waits at most LEASE_DURATION_SECONDS).
"""
import copy
import logging
import socket
import threading
import uuid
from datetime import datetime, timezone

from .api import ApiError, LEASE_GROUP

log = logging.getLogger('runner_agent.executors.kubernetes')

LEASE_DURATION_SECONDS = 60
RENEW_INTERVAL_SECONDS = 10
RENEW_DEADLINE_SECONDS = 40
RETRY_SECONDS = 5
#: A `leaseDurationSeconds` written by another process is honoured when longer than ours, up to this.
LEASE_DURATION_MAX_SECONDS = 3600
#: The Lease's name: this prefix and the runner id (RBAC narrows get and update to it by `resourceNames`).
LEASE_NAME_PREFIX = 'scan-runner-lock-'
#: Labels on the Lease (for kubectl; nothing selects on them, and the orphan clean-up never touches a Lease).
LEASE_APP_LABEL = ('app.kubernetes.io/name', 'scan-runner-agent')
#: The longest holder identity this process writes or logs.
IDENTITY_MAX_CHARS = 120


def lease_name(runner_id):
    return f'{LEASE_NAME_PREFIX}{int(runner_id)}'


def holder_identity(environ):
    """`<pod name>_<random>`: the pod's name (HOSTNAME, which Kubernetes sets to it) and 8 random hex digits."""
    pod = str((environ or {}).get('HOSTNAME') or '').strip() or socket.gethostname() or 'runner'
    return f'{_printable(pod, IDENTITY_MAX_CHARS - 9)}_{uuid.uuid4().hex[:8]}'


def _printable(value, limit=IDENTITY_MAX_CHARS):
    text = ''.join(ch for ch in str(value) if ch.isprintable() and not ch.isspace())
    return text[:limit] or '?'


def _micro_time():
    """A `MicroTime` for `acquireTime` and `renewTime`. Written for people reading the Lease; never compared."""
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _duration(spec):
    value = (spec or {}).get('leaseDurationSeconds')
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return LEASE_DURATION_SECONDS
    return max(LEASE_DURATION_SECONDS, min(value, LEASE_DURATION_MAX_SECONDS))


class RunnerLease:
    """The lock of one runner id. `step()` is one look: take the Lease when it is free, renew it when held; it returns the
    seconds until the next look. `held()` says whether this process may start work now. `release()` gives it up.

    Thread-safe for one thread that calls `step()` and `release()` and any number that call `held()`."""

    def __init__(self, api, runner_id, identity, *, clock, namespace=None):
        self.api = api
        self.runner_id = int(runner_id)
        self.name = lease_name(runner_id)
        self.namespace = namespace or getattr(api, 'namespace', None)
        self.identity = identity
        self._clock = clock
        self._mutex = threading.Lock()
        self._held = False
        #: Monotonic time when the last successful write of this process was sent.
        self._renewed_at = None
        #: The Lease as this process last wrote it (its resourceVersion is the base of the next write).
        self._object = None
        #: (resourceVersion, holder) of the Lease as last seen while waiting, and when it was first seen so.
        self._seen = None
        self._seen_at = None
        #: How often this process took the Lease (a renewal is not a take).
        self.acquisitions = 0
        self._said = None

    # -- what the executor asks ----------------------------------------------------------------------------------------

    def held(self):
        """Held, and the last successful renewal was sent less than RENEW_DEADLINE_SECONDS ago."""
        with self._mutex:
            return self._held and self._clock() < self._renewed_at + RENEW_DEADLINE_SECONDS

    def step(self):
        try:
            if self._held:
                return self._renew()
            return self._try_take()
        except ApiError as exc:
            if self._held:
                self._renewal_failed(exc)
            else:
                self._say(('error', str(exc)), logging.WARNING,
                          'The runner lock (Lease %s) cannot be read or written: %s Trying again every %s seconds.',
                          self.name, exc, RETRY_SECONDS)
            return RETRY_SECONDS

    def release(self):
        """Give the Lease up (no holder, duration 1 s), based on this process's last write: a Lease someone else wrote
        since is left alone. Called once, on the way out, after the last job ended."""
        with self._mutex:
            was_held, self._held = self._held, False
            base = self._object
        if not was_held or base is None:
            return
        body = self._body(base, holder=None, duration=1, acquired=False)
        try:
            written = self.api.replace_lease(self.name, body)
        except ApiError as exc:
            log.warning('Releasing the runner lock (Lease %s) failed: %s It is free %s seconds after its last renewal.',
                        self.name, exc, LEASE_DURATION_SECONDS)
            return
        if written is None:
            log.info('The runner lock (Lease %s) was no longer this process\'s; nothing to release.', self.name)
        else:
            log.info('Released the runner lock (Lease %s).', self.name)

    # -- one look -------------------------------------------------------------------------------------------------------

    def _try_take(self):
        current = self.api.get_lease(self.name)
        if current is None:
            sent = self._clock()
            created = self.api.create_lease(self._body(None, holder=self.identity, duration=LEASE_DURATION_SECONDS,
                                                       acquired=True))
            if created is None:            # another process created it first; read it at the next look
                return RETRY_SECONDS
            self._took(created, sent, previous='')
            return RENEW_INTERVAL_SECONDS
        spec = current.get('spec') or {}
        holder = str(spec.get('holderIdentity') or '')
        seen = (str((current.get('metadata') or {}).get('resourceVersion') or ''), holder)
        now = self._clock()
        if seen != self._seen:
            self._seen, self._seen_at = seen, now
        if holder and holder != self.identity:
            unchanged = now - self._seen_at
            if unchanged < _duration(spec):
                self._say(('waiting', holder), logging.INFO,
                          'The runner lock (Lease %s) is held by %s: no clean-up and no job until it is released or '
                          'not renewed for %s seconds.', self.name, _printable(holder), _duration(spec))
                return RETRY_SECONDS
        sent = self._clock()
        written = self.api.replace_lease(self.name, self._body(current, holder=self.identity,
                                                               duration=LEASE_DURATION_SECONDS,
                                                               acquired=holder != self.identity))
        if written is None:                # someone wrote it since the read; the next look sees who
            return RETRY_SECONDS
        self._took(written, sent, previous=holder if holder != self.identity else '',
                   unchanged=now - self._seen_at)
        return RENEW_INTERVAL_SECONDS

    def _renew(self):
        for _ in range(2):
            sent = self._clock()
            written = self.api.replace_lease(self.name, self._body(self._object, holder=self.identity,
                                                                   duration=LEASE_DURATION_SECONDS, acquired=False))
            if written is not None:
                with self._mutex:
                    self._object, self._renewed_at = written, sent
                self._say(('held',), logging.INFO, 'This process holds the runner lock (Lease %s) again.', self.name)
                return RENEW_INTERVAL_SECONDS
            # 409 or 404: the Lease changed since this process wrote it. Still ours (someone edited it): renew on the
            # new version. Anyone else's, or gone: lost.
            current = self.api.get_lease(self.name)
            holder = str(((current or {}).get('spec') or {}).get('holderIdentity') or '')
            if current is None or holder != self.identity:
                with self._mutex:
                    self._held = False
                    self._seen = (str((current or {}).get('metadata', {}).get('resourceVersion') or ''), holder)
                    self._seen_at = self._clock()
                self._say(('lost', holder), logging.WARNING,
                          'The runner lock (Lease %s) was taken by %s: this process starts no new job until it holds '
                          'the lock again, and then cleans up first.', self.name, _printable(holder or 'nobody'))
                return RETRY_SECONDS
            self._object = current
        return RETRY_SECONDS

    def _renewal_failed(self, exc):
        with self._mutex:
            late = self._clock() >= self._renewed_at + RENEW_DEADLINE_SECONDS
        if late:
            self._say(('late',), logging.WARNING,
                      'The runner lock (Lease %s) was not renewed for %s seconds (%s): no new job is started until it '
                      'is; the running job goes on.', self.name, RENEW_DEADLINE_SECONDS, exc)
        else:
            self._say(('renew-error',), logging.WARNING,
                      'Renewing the runner lock (Lease %s) failed: %s Trying again every %s seconds.', self.name, exc,
                      RETRY_SECONDS)

    def _took(self, written, sent, *, previous, unchanged=None):
        with self._mutex:
            self._held, self._object, self._renewed_at = True, written, sent
            self.acquisitions += 1
        self._said = ('held',)
        if previous:
            log.info('Took the runner lock (Lease %s) as %s: %s did not renew it for %.0f seconds.', self.name,
                     self.identity, _printable(previous), unchanged or 0)
        else:
            log.info('Took the runner lock (Lease %s) as %s.', self.name, self.identity)

    # -- helpers --------------------------------------------------------------------------------------------------------

    def _body(self, base, *, holder, duration, acquired):
        """The Lease to write: `base` (as read or last written, with its resourceVersion) with this spec."""
        body = copy.deepcopy(base) if base else {
            'apiVersion': LEASE_GROUP, 'kind': 'Lease',
            'metadata': {'name': self.name, 'namespace': self.namespace,
                         'labels': {LEASE_APP_LABEL[0]: LEASE_APP_LABEL[1], 'secops.io/runner': str(self.runner_id)}}}
        body['apiVersion'], body['kind'] = LEASE_GROUP, 'Lease'
        body.pop('status', None)
        spec = dict(body.get('spec') or {})
        stamp = _micro_time()
        transitions = spec.get('leaseTransitions')
        transitions = transitions if isinstance(transitions, int) and not isinstance(transitions, bool) else 0
        if holder is None:
            spec.pop('holderIdentity', None)
        else:
            if acquired and base:
                transitions += 1
            spec['holderIdentity'] = holder
        if acquired:
            spec['acquireTime'] = stamp
        spec.update({'leaseDurationSeconds': int(duration), 'renewTime': stamp, 'leaseTransitions': transitions})
        body['spec'] = spec
        return body

    def _say(self, key, level, message, *args):
        """Log a state once: not again until the state changed (a retry in the same state says nothing)."""
        if key == self._said:
            return
        self._said = key
        log.log(level, message, *args)
