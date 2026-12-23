"""The executor interface (design 6.2). The loop drives an executor and knows nothing else about how a job runs.

The loop's order for one job: `admit`, `PUT running`, `start`, then `poll` at the loop's tick while the trace and the
keepalive go out, `cancel` when the dashboard says `canceling` (or the job times out, or the runner is stopped twice),
the final `PUT`, and `cleanup` in every case once `start` returned.

An executor reports through the `sink` it is given in `start`:
- `sink.stage(name, record)`: a step's record, `{started_at, finished_at, exit_code, reason}` (any subset; RFC 3339
  UTC times), merged into what was reported before for that step;
- `sink.log(name, lines)`: log lines of a step (text without a trailing line break; a line may start with its own
  RFC 3339 time, otherwise the trace adds one);
- `sink.image(name, ref)`: the image a step ran, `<ref>@sha256:<digest>` (state report `images`).
`name` is a step name of the job answer; the loop ignores any other name. The sink may be called from any thread.
"""
from .. import protocol


class Refusal(Exception):
    """`admit` (or `start`) refuses the job. `reason` is one of protocol.FAILURE_REASONS; the message is fixed."""

    def __init__(self, reason=protocol.REASON_RUNNER_REFUSED):
        if reason not in protocol.FAILURE_REASONS:
            reason = protocol.REASON_RUNNER_REFUSED
        super().__init__(f'The runner refused the job ({reason}).')
        self.reason = reason


class Status:
    """What `poll` says: running, success, or failed with a reason from protocol.FAILURE_REASONS."""
    RUNNING = 'running'
    SUCCESS = 'success'
    FAILED = 'failed'

    __slots__ = ('state', 'reason')

    def __init__(self, state, reason=None):
        if state not in (self.RUNNING, self.SUCCESS, self.FAILED):
            raise ValueError('unknown executor state')
        if state == self.FAILED and reason not in protocol.FAILURE_REASONS:
            reason = protocol.REASON_STEP_FAILED
        self.state = state
        self.reason = reason if state == self.FAILED else None

    @classmethod
    def running(cls):
        return cls(cls.RUNNING)

    @classmethod
    def success(cls):
        return cls(cls.SUCCESS)

    @classmethod
    def failed(cls, reason=protocol.REASON_STEP_FAILED):
        return cls(cls.FAILED, reason)

    def __repr__(self):
        return f'Status({self.state!r}, {self.reason!r})'


class Executor:
    """Base class; every method an executor must provide raises NotImplementedError here."""

    #: `in-process` or `kubernetes` (sent as `info.executor`).
    name = ''

    def features(self):
        """`info.features`: `{scanners: {name: version}, tags_supported: [...], scanner_data: 'none'|'cache'|'volume',
        isolation: 'uid'|'none'|'pod'}`."""
        raise NotImplementedError

    def admit(self, job):
        """Check the job answer against this executor's own rules (known commands, mounts, pinned images). Raises
        Refusal; returns None when the job may run."""
        raise NotImplementedError

    def start(self, job, sink):
        """Start the job without blocking and return a handle (any object) for poll, cancel and cleanup. Raises
        Refusal, or any other exception for `executor_error`."""
        raise NotImplementedError

    def poll(self, handle):
        """A Status."""
        raise NotImplementedError

    def cancel(self, handle):
        """Stop the job; return only when nothing of it runs any more. Raise when that cannot be confirmed: the loop
        then does not report `cancelled` (part 4.2b)."""
        raise NotImplementedError

    def cleanup(self, handle):
        """Remove what the job left: work directory, secret files, cluster objects."""
        raise NotImplementedError

    def reap_orphans(self):
        """At start-up: remove what an earlier process of this runner left behind."""
        raise NotImplementedError

    def bind(self, runner_id):
        """The runner id the dashboard gave at `verify`, before `reap_orphans` (part 4.2b: the Kubernetes executor labels
        what it creates with it). An executor that does not need it leaves this as it is."""
        return None

    def acquire_runner_lock(self, should_stop):
        """After `bind`, before `reap_orphans` and the first job request: take this runner's lock, waiting while another
        live process of the same runner holds it (part 4.4a: the Kubernetes executor's Lease). True once held; False
        when `should_stop()` turned true first (the runner then stops without cleaning up). An executor whose process
        is the only one of its runner by construction leaves this as it is."""
        return True

    def runner_lock_held(self):
        """Asked before each job request: False means "do not ask for a job now" (the lock could not be renewed in
        time, or another process took it). Cheap; called only between jobs."""
        return True

    def release_runner_lock(self):
        """On the way out, after the last job ended: give the lock up."""
        return None

    def maintenance_due(self, feed_mode):
        """Whether `maintain` has work now. Cheap and side-effect free: the loop asks on every round, and starts `maintain`
        in a thread of its own when the answer is true."""
        return False

    def maintain(self, feed_mode, should_stop):
        """Work an executor does while the runner is idle (RUNNER-01 part 2.4: the `in-process` executor refreshes its
        scanner data in `cache` mode). The loop runs it in a thread of its own, one at a time, while it goes on asking for
        jobs, and a job may run meanwhile. It gets `feed_mode` as the dashboard said when it was started (True, False, or
        None for "not said": read as on) and `should_stop`, a function that turns True when the runner is asked to stop
        or the dashboard says it is in feed mode; it must return soon after that. An executor with no idle work leaves
        this as it is."""
        return None
