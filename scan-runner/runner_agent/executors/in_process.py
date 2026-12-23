"""The `in-process` executor (design 6.3): the steps of a job run as child processes of the runner, in its container.

This is the executor of a Docker Compose installation: no Docker socket, no cluster. One runner process runs one job.

Layout. The job answer's arguments name fixed paths (`/workspace/src`, `/workspace/.reports`, `/tmp/...`) and they
are not rewritten, so a finding keeps the file path it has on the Kubernetes Job path (re-import matches old findings
by path). The executor therefore uses those very directories as the job's work directory: `workspace_dir`
(`/workspace`) and `tmp_dir` (`/tmp`), both tmpfs mounts of the runner container. They are emptied before and after
every job. A binding of a `scratch` volume becomes a directory of the job inside them, a binding of the scanner
database a read-only symbolic link created inside them (to `data_dir`); a binding outside them is refused. A
credential's files are written to the directory the job answer names for it (its `path`, the place the step's
arguments and variables read), which must lie under one of `credential_roots` (by default the two tmpfs mounts of the
Compose file, `DEFAULT_CREDENTIAL_ROOTS`) and outside the work directories.

What the executor can run is what it announces (`features`): a scanner it cannot give its database a place is left out
of `features.scanners` for its scanner data mode (`UNRUNNABLE_SCANNERS`), so the dashboard never leases it such a job.
The upload step's `--callback-base` is the runner's own address, put in front of the step's arguments; a job answer
that names one is refused (9.6).

Users. When the runner may switch users (it starts as root with SETUID and SETGID), every step runs as the scanner user
(65532) with no capabilities, no supplementary groups and a cleaned environment: `isolation: uid`. When it may not, the
steps run as the runner's own user and the runner says `isolation: none`; a compromised scanner can then read
everything the runner can.

Time separation (6.3, 9.4). The clone credential's token is only in the checkout step's environment and the job token
only in the upload step's environment; neither is ever written to a file or put on a command line. Between two steps,
and at the end, every process of the job is stopped (SIGTERM, then SIGKILL) and its end is verified, so no scanner
process is alive while a credential is in reach. The runner never reads a job file (the upload step does, as the scanner
user), so a report that is a symbolic link cannot make the runner upload one of its own files.

A process that cannot be stopped ends the job with `executor_error`, and the runner stops asking for jobs and exits
(Compose restarts it): the next job must not start next to a process of the last one.

DAST (design 7.2, part 3.1). The same runner, started inside the pinned ZAP image (Compose service `runner-dast`, the
agent and the step commands copied there by the one-shot `runner-tools` service), finds ZAP (`zap_dir`, `/zap/zap.sh`)
and then also runs DAST jobs: it announces ZAP and the tag `dast`, and its steps run as the image's own user `zap`
(1000) unless `scanner_uid` says otherwise. The ZAP image's work directory (`zap_work_dir`, `/zap/wrk`) and home
(`zap_home_dir`, `/home/zap`) are two more work directories, emptied before and after every job like the other two.
The job's four steps, as the Kubernetes Job has them:

- `runner-tools` copies the runner's commands to the ZAP container on the Job path. Here they are already in
  `commands_dir`; the step is checked (it copies only files of `commands_dir`, and the volume it fills is bound only
  read-only at `commands_dir`) and recorded as done without starting a process.
- `zap-home-seed` (an API scan) copies the ZAP image's own `.ZAP` and `.ZAP_D` into the empty ZAP home. The tmpfs over
  `/home/zap` hides the image's copy, so the executor copies from `zap_home_seed_dir`, which the Compose service
  `runner-dast-home` fills from the same image, into the place the ZAP step binds as its home, as the step user.
- `scanner-zap` runs `run-scanner` with its arguments untouched (ZAP's arguments and exit codes are run-scanner's: 0, 1,
  2, 78, 79), the scan login's files (`dast-login`) written for this step only and removed when it ends, and the API
  document (`files`) written to the directory the answer names (under `file_roots`). Its output, `SECOPS_STAGE` lines
  included, is the stage `scanner-zap` of the trace, which is where the scan page reads the sub-stages.
- `upload-report` as for any job.

Before the ZAP step (and when the job is admitted) every host the step is told to reach (target, document address,
check address, the login's token endpoint) is checked by `netguard` (design 9.6): an address that is private, local or
of the runner's own networks fails the job with `destination_refused`, unless `allow_private_targets` or
`allowed_target_cidrs` opens it.
"""
import ctypes
import errno
import logging
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from collections import namedtuple

from .. import datacache, netguard, protocol
from ..config import ConfigError
from ..trace import utc_stamp
from .base import Executor, Refusal, Status

log = logging.getLogger('runner_agent.executors.in_process')

NAME = 'in-process'

#: The environment variables that carry the two tokens to `runner.py checkout` and `runner.py upload-report`
#: (they read them before their `--credential-file`/`--token-file`). Only the step that owns the credential gets its
#: variable; a step's own `env` may not name either (refused), and neither is passed on from the runner's environment.
CLONE_TOKEN_ENV = 'RUNNER_CLONE_TOKEN'
CALLBACK_TOKEN_ENV = 'RUNNER_CALLBACK_TOKEN'

DEFAULT_WORKSPACE_DIR = '/workspace'
DEFAULT_TMP_DIR = '/tmp'
#: Where the image keeps the step commands (`checkout`, `run-scanner`, `upload-report`; scan-runner/bin/).
DEFAULT_COMMANDS_DIR = '/opt/scan-runner'
#: `[runners.in_process] data_dir` (6.1).
DEFAULT_DATA_DIR = '/var/lib/scan-runner/data'
DEFAULT_SCANNER_DATA = protocol.SCANNER_DATA_NONE
#: `[runners.in_process] credential_roots`: where a job's credential directories may be. Each is a tmpfs of its own in
#: the Compose file (deploy/compose/runner.compose.yml), so the read-only root file system leaves them writable and
#: emptying one at start-up removes only what an earlier job left. The paths the dashboard's jobs name lie under them:
#: its clone, callback and registry CA credentials under the first, the image registry login is the second.
DEFAULT_CREDENTIAL_ROOTS = ('/var/run/secrets', '/etc/image-registry')
#: A credential's files' mode when the answer names none, and the only bits a mode from the answer may have.
DEFAULT_CREDENTIAL_MODE = 0o400
CREDENTIAL_MODE_ALLOWED_BITS = 0o444
#: The scanner user of the image (Dockerfile: `scanrunner`, 65532:65532).
SCANNER_UID = 65532
SCANNER_GID = 65532

#: The commands this executor runs as a program of `commands_dir`. The two of the ZAP job that the executor carries out
#: itself are ZAP_JOB_COMMANDS; the build sandbox's (design 7.3) is refused here.
SUPPORTED_COMMANDS = (protocol.COMMAND_CHECKOUT, protocol.COMMAND_RUN_SCANNER, protocol.COMMAND_UPLOAD_REPORT)
#: The ZAP job's copy steps (design 7.2), only in a DAST job on a runner that found ZAP (see the module docstring).
ZAP_JOB_COMMANDS = (protocol.COMMAND_RUNNER_TOOLS, protocol.COMMAND_ZAP_HOME_SEED)
#: Which step command may name which credential. The clone credential is the checkout's alone and the callback
#: credential the upload's alone: the time separation of 6.3 depends on it. The scan login is the ZAP step's alone (a
#: `run-scanner` step of the ZAP image, checked in `_step`).
CREDENTIAL_COMMANDS = {
    protocol.CREDENTIAL_CLONE: (protocol.COMMAND_CHECKOUT,),
    protocol.CREDENTIAL_CALLBACK: (protocol.COMMAND_UPLOAD_REPORT,),
    protocol.CREDENTIAL_IMAGE_REGISTRY: (protocol.COMMAND_RUN_SCANNER,),
    protocol.CREDENTIAL_REGISTRY_CA: (protocol.COMMAND_RUN_SCANNER,),
    protocol.CREDENTIAL_DAST_LOGIN: (protocol.COMMAND_RUN_SCANNER,),
}
#: The scan login file that names the identity provider's token endpoint (`dast_login_service.SECRET_KEYS`): a host the
#: ZAP step reaches, so `netguard` checks it too.
DAST_LOGIN_TOKEN_URL_FILE = 'token_url'

#: The ZAP image (design 7.2). `zap_dir` holds ZAP's launcher; a runner that finds it there is a DAST runner.
DEFAULT_ZAP_DIR = '/zap'
ZAP_LAUNCHER = 'zap.sh'
#: ZAP's work directory and home in the image (the Job path's `zap-wrk` and `zap-home` volumes): two more tmpfs work
#: directories of the `runner-dast` service.
DEFAULT_ZAP_WORK_DIR = '/zap/wrk'
DEFAULT_ZAP_HOME_DIR = '/home/zap'
#: A read-only copy of the image's own `.ZAP` and `.ZAP_D`, which the tmpfs over the home hides (the `zap-home-seed`
#: step copies from here).
DEFAULT_ZAP_HOME_SEED_DIR = '/opt/zap-home-seed'
#: Where a DAST job's non-secret files (the API document) may be written: the directory the dashboard's job names,
#: a tmpfs of the `runner-dast` service.
DEFAULT_FILE_ROOTS = ('/var/run/secops-dast-spec',)
#: The ZAP image's user (`zap`): the steps of a DAST runner run as it unless `scanner_uid` names another. The job
#: answer names it for the ZAP image's steps and 65532 for the runner image's, as the Kubernetes Job does.
ZAP_UID = 1000
ZAP_GID = 1000
ZAP_SCANNER = 'ZAP'
#: The job tag of a DAST job (the dashboard's `scan_job_plan.TAG_DAST`); announced in `features.tags_supported`.
TAG_DAST = 'dast'
#: The program of the `zap-home-seed` step (the Job path's entry point of that step).
COPY_PROGRAM = '/bin/cp'
_ZAP_JAR = re.compile(r'^zap-(\d+(?:\.\d+){1,3})\.jar$')
#: The credential whose `token` file travels in an environment variable instead of a file.
TOKEN_ENV_BY_CREDENTIAL = {protocol.CREDENTIAL_CLONE: CLONE_TOKEN_ENV, protocol.CREDENTIAL_CALLBACK: CALLBACK_TOKEN_ENV}

#: Passed from the runner's own environment to every step when set: what the image's ENV holds (PATH, the scanner
#: versions run-scanner records, Python's output settings), the locale, and the proxy and CA settings of the
#: installation (the Kubernetes executor takes its proxy settings from the runner's environment too, 6.4). Nothing
#: else of the runner's environment reaches a step.
SCANNER_VERSION_ENV = {
    'Trivy': ('trivy', 'TRIVY_VERSION'),
    'Trivy Image': ('trivy', 'TRIVY_VERSION'),
    'Semgrep': ('semgrep', 'SEMGREP_VERSION'),
    'OSV-Scanner': ('osv-scanner', 'OSV_SCANNER_VERSION'),
    'Syft': ('syft', 'SYFT_VERSION'),
    'Dependency-Check': ('/opt/tools/dependency-check/bin/dependency-check.sh', 'DEPENDENCY_CHECK_VERSION'),
    'Gitleaks': ('gitleaks', 'GITLEAKS_VERSION'),
    'Grype': ('grype', 'GRYPE_VERSION'),
}
#: Scanners this executor cannot run in a scanner data mode, and why. `features()` leaves them out of
#: `features.scanners`, so routing never leases such a job to this runner (rather than the runner refusing it after the
#: lease). In `cache` mode the runner keeps Grype's and OSV-Scanner's data under `data_dir` (part 2.4) and places them
#: inside the work directories, so both are runnable there, once their data is complete (`features()`).
UNRUNNABLE_SCANNERS = {
    protocol.SCANNER_DATA_NONE: {
        # Its database goes to /grype-db (the Job path's own 6Gi emptyDir), outside the work directories, and unpacked
        # it is larger than the Compose runner's 2 GiB /tmp.
        'Grype': 'no place for its database',
        # It needs the build sandbox, which runs only as a pod (7.3).
        'Dependency-Check': 'needs the build sandbox',
    },
    protocol.SCANNER_DATA_CACHE: {
        'Dependency-Check': 'needs the build sandbox',
    },
    protocol.SCANNER_DATA_VOLUME: {
        # The dashboard refuses Grype whenever the scanner database volume or the feed is set.
        'Grype': 'refused with the scanner database volume',
        'Dependency-Check': 'needs the build sandbox',
        # Its database binding is /db/osv, outside the work directories.
        'OSV-Scanner': 'no place for its database binding',
    },
}


def parse_data_scanners(value):
    """`data_scanners` (a comma-separated string, or a list in config.toml) as a tuple of scanner names in the
    application's spelling, each once, in the order given. The scanners the runner knows are `SCANNER_VERSION_ENV`'s and
    ZAP; the match ignores case, as the application's own `--enable-scans` does. Raises ConfigError for a name that is none
    of them and for a list with no name in it; the message names the allowed values."""
    known = {name.lower(): name for name in (*SCANNER_VERSION_ENV, ZAP_SCANNER)}
    allowed = ', '.join(known.values())
    if isinstance(value, str):
        items = value.split(',')
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise ConfigError(f'data_scanners must be a comma-separated list of scanner names. Allowed: {allowed}.')
    picked, unknown = [], []
    for item in items:
        if not isinstance(item, str):
            raise ConfigError(f'data_scanners must be a comma-separated list of scanner names. Allowed: {allowed}.')
        item = item.strip()
        if not item:
            continue
        canonical = known.get(item.lower())
        if canonical is None:
            unknown.append(re.sub(r'[^A-Za-z0-9 ._-]', '?', item)[:40])
        elif canonical not in picked:
            picked.append(canonical)
    if unknown:
        raise ConfigError(f'data_scanners names no scanner I know: {", ".join(unknown)}. Allowed: {allowed}.')
    if not picked:
        raise ConfigError(f'data_scanners names no scanner. Leave it unset for all scanners, or name some. Allowed: {allowed}.')
    return tuple(picked)


PASSED_ENVIRONMENT = (('PATH', 'LANG', 'LC_ALL', 'TZ', 'PYTHONDONTWRITEBYTECODE', 'PYTHONUNBUFFERED',
                       'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'no_proxy',
                       'SSL_CERT_FILE', 'SSL_CERT_DIR', 'REQUESTS_CA_BUNDLE',
                       # The ZAP image's own (its Dockerfile's ENV): Java for zap.sh, ZAP's launcher and port.
                       'JAVA_HOME', 'ZAP_PATH', 'ZAP_PORT')
                      + tuple(sorted({env for _binary, env in SCANNER_VERSION_ENV.values()})))
#: Set for every step: Python never reads a user site directory under HOME (= the job's tmp directory, which an
#: earlier step of the same job could have filled) in runner.py's own steps.
FIXED_ENVIRONMENT = {'PYTHONNOUSERSITE': '1'}
#: Names a step's `env` may not set: the two token variables, the runner's own settings, and variables that load
#: code into a process (dynamic loader, Python, shells, git's configuration from the environment).
REFUSED_ENV_NAMES = frozenset({CLONE_TOKEN_ENV, CALLBACK_TOKEN_ENV, 'SCAN_RUNNER_TOKEN', 'SCAN_RUNNER_TOKEN_FILE',
                               'SCAN_RUNNER_URL', 'PATH', 'BASH_ENV', 'ENV', 'GIT_ASKPASS', 'SSH_ASKPASS',
                               'GIT_EXEC_PATH', 'GIT_SSH', 'GIT_SSH_COMMAND', 'GIT_PROXY_COMMAND'})
REFUSED_ENV_PREFIXES = ('LD_', 'DYLD_', 'PYTHON', 'GIT_CONFIG')

#: Bounds of a job answer this executor accepts (beyond them it is not a job the dashboard writes).
MAX_STEPS = 64
MAX_ARGS = 4096
MAX_ARG_CHARS = 64 * 1024
MAX_ENV_ENTRIES = 128
MAX_ENV_VALUE_CHARS = 32 * 1024
MAX_CREDENTIAL_FILE_BYTES = 1024 * 1024
STEP_NAME_MAX_CHARS = 63

#: Stopping a job's processes: SIGTERM, up to KILL_GRACE_SECONDS for them to end (Docker's `stop` default; the design
#: names no number), then SIGKILL, repeated until none is left or KILL_VERIFY_SECONDS have passed. Not settings: the
#: executor options of the same names exist for the tests.
KILL_GRACE_SECONDS = 10
KILL_VERIFY_SECONDS = 10
KILL_POLL_SECONDS = 0.05
#: How long output is still read after a step's own process ended (from processes it left behind, which are stopped
#: next).
DRAIN_AFTER_EXIT_SECONDS = 2
SELECT_SECONDS = 0.1
READ_CHUNK_BYTES = 64 * 1024
#: A line longer than this is passed on in pieces (the trace cuts a line at the same size, 4.5).
LINE_MAX_BYTES = protocol.TRACE_PATCH_MAX_BYTES
#: The umask of every step: what the scanner user writes is its own.
STEP_UMASK = 0o077

#: The `reason` of a stage record (the words a Kubernetes container status uses, plus one for a stopped step).
STAGE_COMPLETED = 'Completed'
STAGE_ERROR = 'Error'
STAGE_CANCELLED = 'Cancelled'

#: Executor options (`[runners.in_process]`, 6.1); anything else is a configuration error.
OPTION_NAMES = frozenset({'workspace_dir', 'tmp_dir', 'commands_dir', 'data_dir', 'scanner_data', 'scanner_uid',
                          'scanner_gid', 'credential_roots', 'kill_grace_seconds', 'kill_verify_seconds',
                          'wipe_unmounted_work_dirs', 'harden_process', 'allow_private_targets',
                          'allowed_target_cidrs', 'zap_dir', 'zap_work_dir', 'zap_home_dir', 'zap_home_seed_dir',
                          'file_roots', 'data_scanners'})

_KILL_ALL_SOURCE = ('import os, sys\n'
                    'try:\n'
                    '    os.kill(-1, int(sys.argv[1]))\n'
                    'except ProcessLookupError:\n'
                    '    pass\n')
_PR_SET_DUMPABLE = 4
_PR_SET_CHILD_SUBREAPER = 36

Proc = namedtuple('Proc', 'pid ppid pgid sid uids zombie')


def _refuse(reason=protocol.REASON_RUNNER_REFUSED):
    raise Refusal(reason)


# -- processes ----------------------------------------------------------------------------------------------------------

def _proc_entry(root, pid):
    with open(os.path.join(root, str(pid), 'stat'), 'rb') as handle:
        raw = handle.read().decode('ascii', errors='replace')
    fields = raw[raw.rfind(')') + 2:].split()
    uids = set()
    with open(os.path.join(root, str(pid), 'status'), 'rb') as handle:
        for line in handle.read().decode('ascii', errors='replace').splitlines():
            if line.startswith('Uid:'):
                uids = {int(value) for value in line.split()[1:]}
                break
    return Proc(pid, int(fields[1]), int(fields[2]), int(fields[3]), frozenset(uids), fields[0] in ('Z', 'X'))


def list_processes(proc_root='/proc'):
    """Every process the runner can see: `/proc` on Linux, `ps` elsewhere (no session id there)."""
    if os.path.exists(os.path.join(proc_root, 'self', 'stat')):
        found = []
        for entry in os.listdir(proc_root):
            if not entry.isdigit():
                continue
            try:
                found.append(_proc_entry(proc_root, int(entry)))
            except (OSError, ValueError, IndexError):
                continue        # ended while it was read
        return found
    done = subprocess.run(['ps', '-A', '-o', 'pid=,ppid=,pgid=,uid=,stat='], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=False, timeout=30)
    found = []
    for line in done.stdout.decode('ascii', errors='replace').splitlines():
        parts = line.split()
        if len(parts) < 5 or not all(part.lstrip('-').isdigit() for part in parts[:4]):
            continue
        pid, ppid, pgid, uid = (int(part) for part in parts[:4])
        found.append(Proc(pid, ppid, pgid, None, frozenset({uid}), parts[4].startswith('Z')))
    return found


def _ancestors(processes, pid):
    parents = {proc.pid: proc.ppid for proc in processes}
    chain = {pid}
    while pid in parents and parents[pid] not in chain and parents[pid] > 0:
        pid = parents[pid]
        chain.add(pid)
    return chain


def _refresher_processes(processes, roots):
    """The pids of `processes` that belong to the data refresher: its download commands (`roots`, each the leader of a
    session and group of its own), whatever has such a leader as session or group, and every descendant of those. The job's
    clean-up never signals or counts them."""
    if not roots:
        return set()
    children = {}
    for proc in processes:
        children.setdefault(proc.ppid, []).append(proc.pid)
    found = {proc.pid for proc in processes
             if proc.pid in roots or proc.pgid in roots or (proc.sid is not None and proc.sid in roots)}
    frontier = list(found | set(roots))
    while frontier:
        for child in children.get(frontier.pop(), ()):
            if child not in found:
                found.add(child)
                frontier.append(child)
    return found


class OwnUser:
    """Steps run as the runner's own user (`isolation: none`)."""

    isolation = protocol.ISOLATION_NONE

    def __init__(self):
        self.step_uid = os.getuid()
        self.step_gid = os.getgid()

    def popen_kwargs(self):
        return {}

    def owns(self, proc):
        """Whether every process of this user belongs to the job (never: the runner itself is one of them)."""
        return False

    def kill_all(self, signum):
        """Nothing to do: there is no user whose every process belongs to the job."""

    def chown(self, path):
        """Nothing to do: the runner's own files are already the step's."""

    def reclaim(self, path):
        """Nothing to do: the runner already owns its work directories."""


class ScannerUser:
    """Steps run as the scanner user, which owns no process but the job's (`isolation: uid`)."""

    isolation = protocol.ISOLATION_UID

    def __init__(self, uid=SCANNER_UID, gid=SCANNER_GID):
        if uid in (0, os.getuid()) or gid == 0:
            raise ConfigError('The scanner user must be another user than the runner\'s, and not root.')
        self.step_uid = uid
        self.step_gid = gid

    def popen_kwargs(self):
        return {'user': self.step_uid, 'group': self.step_gid, 'extra_groups': []}

    def owns(self, proc):
        return self.step_uid in proc.uids

    def kill_all(self, signum):
        """Signal every process of the scanner user at once, from a process of that user: `kill(-1)` reaches every
        process the sender may signal, including those that left their session, and cannot be outrun by a fork."""
        try:
            subprocess.run([sys.executable, '-I', '-S', '-c', _KILL_ALL_SOURCE, str(int(signum))], env={}, cwd='/',
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           close_fds=True, check=False, timeout=30, **self.popen_kwargs())
        except (OSError, subprocess.SubprocessError):
            log.warning('Signalling the scanner user\'s processes failed; each one is signalled on its own.')

    def chown(self, path):
        os.chown(path, self.step_uid, self.step_gid, follow_symlinks=False)

    def reclaim(self, path):
        """Give a work directory back to the runner before its mode is set: the runner keeps CHOWN but not FOWNER, so
        it may not change the mode of a directory the step user owns (the previous job gave it to that user)."""
        os.chown(path, os.geteuid(), os.getegid(), follow_symlinks=False)


def detect_identity(uid=SCANNER_UID, gid=SCANNER_GID):
    """ScannerUser when this process can start a process as the scanner user (it tries once), else OwnUser."""
    if os.geteuid() != 0 or uid in (0, os.getuid()):
        return OwnUser()
    try:
        done = subprocess.run([sys.executable, '-I', '-S', '-c', ''], env={}, cwd='/', stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, check=False,
                              timeout=30, user=uid, group=gid, extra_groups=[])
    except (OSError, subprocess.SubprocessError, ValueError):
        return OwnUser()
    return ScannerUser(uid, gid) if done.returncode == 0 else OwnUser()


def _harden_runner_process():
    """Linux: no core dumps (a step's crash must not leave its environment in the work directory), the runner's own
    memory and environment unreadable through /proc by a step of the same user, and orphaned step processes
    re-parented to the runner (so a step that leaves its session is still found)."""
    import resource
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        log.warning('Core dumps could not be switched off.')
    if not sys.platform.startswith('linux'):
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0)
        return libc.prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0
    except (OSError, AttributeError):
        log.warning('The runner process could not be hardened (prctl).')
        return False


def _has_exited(process):
    """Whether the step's own process ended, without reaping it (WNOWAIT): until it is reaped, its process id, which
    is also the id of the step's session and process group, cannot be given to another process."""
    if process.returncode is not None:
        return True
    if hasattr(os, 'waitid') and hasattr(os, 'WNOWAIT'):
        try:
            return os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
        except ChildProcessError:
            return True
    return process.poll() is not None


def _stop_runner():
    """The default answer to processes that could not be stopped: the agent's own SIGTERM handling (finish, stop)."""
    os.kill(os.getpid(), signal.SIGTERM)


# -- paths --------------------------------------------------------------------------------------------------------------

def _inside(path, root):
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _clean_absolute(value):
    """`value` when it is an absolute, already normalised path; None otherwise."""
    if not isinstance(value, str) or not value or '\x00' in value or not os.path.isabs(value):
        return None
    return value if os.path.normpath(value) == value and not value.startswith('//') else None


def _make_dirs(root, path, owner, mode=0o700):
    """Create the directories from `root` (exclusive) to `path` (inclusive), refusing any existing component that is a
    symbolic link or not a directory. Called only while no process of the job runs."""
    relative = os.path.relpath(path, root)
    current = root
    if relative == os.curdir:
        return
    for part in relative.split(os.sep):
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            os.mkdir(current, mode)
            owner(current)
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise OSError(errno.ENOTDIR, 'not a directory')


def _remove_entry(path):
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(info.st_mode):
        _rmtree(path)
    else:
        os.unlink(path)


def _rmtree(path):
    """shutil.rmtree (which never follows a symbolic link), and a directory a step made unwritable (`chmod 0500`) is
    made writable again, once, by its owner or root."""
    retried = set()

    def retry(_function, failed, error):
        exc = error[1] if isinstance(error, tuple) else error
        if isinstance(exc, FileNotFoundError):
            return
        if failed in retried:
            raise exc
        retried.add(failed)
        parent = os.path.dirname(failed)
        if stat.S_ISDIR(os.lstat(parent).st_mode):
            os.chmod(parent, 0o700)
        try:
            info = os.lstat(failed)
        except FileNotFoundError:
            return
        if stat.S_ISDIR(info.st_mode):
            os.chmod(failed, 0o700)
            shutil.rmtree(failed, **kwargs)
        else:
            os.unlink(failed)

    kwargs = {'onexc': retry} if sys.version_info >= (3, 12) else {'onerror': retry}
    shutil.rmtree(path, **kwargs)


def _empty_dir(path):
    """Remove everything inside `path` (symbolic links are removed, never followed)."""
    try:
        entries = os.listdir(path)
    except FileNotFoundError:
        return
    for entry in entries:
        _remove_entry(os.path.join(path, entry))


# -- the job ------------------------------------------------------------------------------------------------------------

class _Step:
    __slots__ = ('name', 'command', 'argv', 'env', 'cwd', 'credentials', 'links', 'dirs', 'image', 'files',
                 'guard_urls', 'public_urls', 'local', 'tools_volumes', 'copy_volume', 'copy_sources')

    def __init__(self, name, command, argv, env, cwd, credentials, links, dirs, image=protocol.STEP_IMAGE_RUNNER):
        self.name = name
        self.command = command
        self.argv = argv
        self.env = env
        self.cwd = cwd
        self.credentials = credentials
        self.links = links
        self.dirs = dirs
        self.image = image
        #: The job files (by name) this step binds; written before it, removed after it.
        self.files = []
        #: The URLs whose hosts `netguard` checks before the step (the ZAP step's).
        self.guard_urls = []
        #: MS-PUBLIC-01: the clone address of a checkout that is handed no clone token; `netguard` checks its host
        #: with a guard that has no operator allowance (see `InProcessExecutor.public_guard`).
        self.public_urls = []
        #: True for `runner-tools`: carried out by the executor, no process.
        self.local = False
        #: The scratch volumes this step binds read-only at `commands_dir` (the ZAP step's `runner-tools` binding).
        self.tools_volumes = []
        #: `runner-tools` and `zap-home-seed`: the scratch volume the step copies into, and what it copies.
        self.copy_volume = None
        self.copy_sources = []


class _Job:
    """The handle `start` returns."""

    def __init__(self, job_id, steps, credentials, sink, files=None):
        self.job_id = job_id
        self.steps = steps
        self.credentials = credentials
        self.files = files or {}
        self.sink = sink
        self.lock = threading.Lock()
        self.cancel_event = threading.Event()
        self.leaders = set()
        self.process = None
        self.status = None
        self.thread = None
        self.secret_dirs = set()

    def __repr__(self):
        return f'<in-process job {self.job_id}>'


class InProcessExecutor(Executor):
    name = NAME

    def __init__(self, options=None, runner=None, *, identity=None, base_environ=None, process_lister=None,
                 on_unverified=None, resolver=None, local_networks=None):
        options = dict(options or {})
        unknown = sorted(set(options) - OPTION_NAMES)
        if unknown:
            raise ConfigError('[runners.in_process] has unknown settings: ' + ', '.join(unknown) + '.')
        self.workspace_dir = self._directory_option(options, 'workspace_dir', DEFAULT_WORKSPACE_DIR)
        self.tmp_dir = self._directory_option(options, 'tmp_dir', DEFAULT_TMP_DIR)
        if _inside(self.workspace_dir, self.tmp_dir) or _inside(self.tmp_dir, self.workspace_dir):
            raise ConfigError('workspace_dir and tmp_dir must not contain each other.')
        # DAST (design 7.2): a runner in the ZAP image finds ZAP's launcher and gets ZAP's two work directories.
        self.zap_dir = self._path_option(options, 'zap_dir', DEFAULT_ZAP_DIR)
        launcher = os.path.join(self.zap_dir, ZAP_LAUNCHER)
        self.zap = os.path.isfile(launcher) and os.access(launcher, os.X_OK)
        self.zap_roots = ()
        self.zap_work_dir = self.zap_home_dir = self.zap_home_seed_dir = None
        if self.zap:
            self.zap_work_dir = self._directory_option(options, 'zap_work_dir', DEFAULT_ZAP_WORK_DIR)
            self.zap_home_dir = self._directory_option(options, 'zap_home_dir', DEFAULT_ZAP_HOME_DIR)
            self.zap_home_seed_dir = self._path_option(options, 'zap_home_seed_dir', DEFAULT_ZAP_HOME_SEED_DIR)
            self.zap_roots = (self.zap_work_dir, self.zap_home_dir)
            roots = (self.workspace_dir, self.tmp_dir) + self.zap_roots
            if any(_inside(one, other) for i, one in enumerate(roots) for j, other in enumerate(roots) if i != j):
                raise ConfigError('workspace_dir, tmp_dir, zap_work_dir and zap_home_dir must not contain each other.')
            if any(_inside(self.zap_home_seed_dir, root) or _inside(root, self.zap_home_seed_dir) for root in roots):
                raise ConfigError('zap_home_seed_dir must be outside the work directories.')
        self.commands_dir = self._path_option(options, 'commands_dir', DEFAULT_COMMANDS_DIR)
        self.data_dir = self._path_option(options, 'data_dir', DEFAULT_DATA_DIR)
        if any(_inside(self.data_dir, root) or _inside(root, self.data_dir) for root in self.work_roots):
            raise ConfigError('data_dir must be outside workspace_dir and tmp_dir.')
        self.scanner_data = options.get('scanner_data', DEFAULT_SCANNER_DATA)
        if self.scanner_data not in protocol.SCANNER_DATA_MODES:
            raise ConfigError('scanner_data must be one of: ' + ', '.join(protocol.SCANNER_DATA_MODES) + '.')
        roots = options.get('credential_roots', DEFAULT_CREDENTIAL_ROOTS)
        if isinstance(roots, str) or not isinstance(roots, (list, tuple)):
            raise ConfigError('credential_roots must be a list of absolute paths.')
        self.credential_roots = []
        for root in roots:
            clean = _clean_absolute(root)
            if clean is None or clean == os.sep or any(
                    _inside(os.path.realpath(clean), work) or _inside(work, os.path.realpath(clean))
                    for work in self.work_roots + (self.data_dir,)):
                raise ConfigError('Every credential root must be an absolute path other than /, outside workspace_dir, '
                                  'tmp_dir and data_dir.')
            self.credential_roots.append(clean)
        file_roots = options.get('file_roots', DEFAULT_FILE_ROOTS)
        if isinstance(file_roots, str) or not isinstance(file_roots, (list, tuple)):
            raise ConfigError('file_roots must be a list of absolute paths.')
        self.file_roots = []
        for root in file_roots:
            clean = _clean_absolute(root)
            if clean is None or clean == os.sep or any(
                    _inside(os.path.realpath(clean), work) or _inside(work, os.path.realpath(clean))
                    for work in self.work_roots + (self.data_dir,)) or any(
                    _inside(clean, other) or _inside(other, clean) for other in self.credential_roots):
                raise ConfigError('Every file root must be an absolute path other than /, outside workspace_dir, '
                                  'tmp_dir, data_dir and the credential roots.')
            self.file_roots.append(clean)
        allow_private = options.get('allow_private_targets', False)
        if not isinstance(allow_private, bool):
            raise ConfigError('allow_private_targets must be true or false.')
        try:
            allowed = netguard.parse_cidrs(options.get('allowed_target_cidrs'))
        except netguard.GuardConfigError as exc:
            raise ConfigError(str(exc)) from None
        #: Design 9.6: the hosts of a DAST step are checked before it runs (see `netguard`).
        self.guard = netguard.Guard(allow_private=allow_private, allowed=allowed, resolver=resolver,
                                    local_networks=local_networks)
        #: MS-PUBLIC-01: a checkout with no clone token reaches a host the user's address names (one of the two
        #: public hosts, but the name is resolved here), so it is checked by a guard that no operator setting
        #: (`allow_private_targets`, `allowed_target_cidrs`) opens: a private, loopback or link-local answer is refused.
        self.public_guard = netguard.Guard(allow_private=False, allowed=(), resolver=resolver,
                                           local_networks=local_networks)
        self.wipe_credential_roots = bool(options.get('wipe_unmounted_work_dirs'))
        default_uid, default_gid = (ZAP_UID, ZAP_GID) if self.zap else (SCANNER_UID, SCANNER_GID)
        self.scanner_uid = int(options.get('scanner_uid', default_uid))
        self.kill_grace = self._seconds_option(options, 'kill_grace_seconds', KILL_GRACE_SECONDS)
        self.kill_verify = self._seconds_option(options, 'kill_verify_seconds', KILL_VERIFY_SECONDS)
        if not options.get('wipe_unmounted_work_dirs'):
            for root in self.work_roots:
                if not os.path.ismount(root):
                    raise ConfigError(f'The in-process executor empties {root} before and after every job, so it must '
                                      'be a mount of its own (a tmpfs in the Compose file).')
        self.callback_url = (getattr(runner, 'url', None) or '').rstrip('/') or None
        self.ca_file = getattr(runner, 'tls_ca_file', None)
        output_limit = getattr(runner, 'output_limit_bytes', None)
        self.output_limit = output_limit if isinstance(output_limit, int) and output_limit > 0 \
            else protocol.TRACE_STAGE_MAX_BYTES
        self.base_environ = dict(os.environ if base_environ is None else base_environ)
        #: The runner's own scanner data (design 7.1); used only while `scanner_data` is `cache`.
        #: `data_scanners` (the environment's SCAN_RUNNER_DATA_SCANNERS): the scanners whose data the cache keeps. Unset:
        #: every component. A scanner outside it is not announced in `cache` mode (`features`), whatever binary is present.
        self.data_scanners = parse_data_scanners(options['data_scanners']) if 'data_scanners' in options else None
        self.cache = datacache.DataCache(
            self.data_dir, environ=self.base_environ,
            components=None if self.data_scanners is None else datacache.components_for(self.data_scanners))
        self._lister = process_lister or list_processes
        self._on_unverified = on_unverified or _stop_runner
        self._subreaper = False
        if options.get('harden_process', True):
            self._subreaper = _harden_runner_process()
        self.identity = identity if identity is not None else detect_identity(
            self.scanner_uid, int(options.get('scanner_gid', default_gid)))
        if self.identity.isolation == protocol.ISOLATION_NONE:
            log.warning('The runner cannot switch to the scanner user: steps run as the runner\'s own user '
                        '(isolation: none). A compromised scanner can read the runner\'s token and the job\'s '
                        'credentials.')
        self.tainted = False
        self._current = None

    # -- options --------------------------------------------------------------------------------------------------------

    @property
    def work_roots(self):
        return (self.workspace_dir, self.tmp_dir) + self.zap_roots

    @staticmethod
    def _path_option(options, key, default):
        value = _clean_absolute(options.get(key, default))
        if value is None:
            raise ConfigError(f'{key} must be an absolute path.')
        return value

    def _directory_option(self, options, key, default):
        value = self._path_option(options, key, default)
        if not os.path.isdir(value) or value == os.sep:
            raise ConfigError(f'{key} must be an existing directory other than /.')
        return os.path.realpath(value)

    @staticmethod
    def _seconds_option(options, key, default):
        value = options.get(key, default)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 600:
            raise ConfigError(f'{key} must be a number of seconds between 0 and 600.')
        return value

    # -- features -------------------------------------------------------------------------------------------------------

    def effective_scanner_data(self):
        """The mode this runner announces and acts on. A `cache` runner that finds the scanner data updater's status file
        in `data_dir` writes nothing and announces `volume` instead: a volume never has two writers (design 7.1)."""
        if self.scanner_data == protocol.SCANNER_DATA_CACHE and self.cache.external_writer():
            return protocol.SCANNER_DATA_VOLUME
        return self.scanner_data

    def features(self):
        path = self.base_environ.get('PATH', os.defpath)
        mode = self.effective_scanner_data()
        scanners = {}
        for scanner, (binary, version_env) in SCANNER_VERSION_ENV.items():
            present = (os.path.isfile(binary) and os.access(binary, os.X_OK)) if os.path.isabs(binary) \
                else shutil.which(binary, path=path) is not None
            if present:
                scanners[scanner] = str(self.base_environ.get(version_env) or 'unknown')[:40]
        for scanner in UNRUNNABLE_SCANNERS.get(mode, {}):
            scanners.pop(scanner, None)
        if mode == protocol.SCANNER_DATA_CACHE:
            # The rule of part 2.4: a cache runner announces a scanner that keeps a database only once every component
            # it reads has a complete live generation. A scan never starts against data that is not there.
            for scanner in list(scanners):
                if not self.cache.scanner_ready(scanner):
                    scanners.pop(scanner)
        # The tag `dast` only in the ZAP image (part 3.1); the build sandbox never runs here. No volume of its own
        # configuration (the feed registry login and local Semgrep rules come with a later part).
        tags = []
        if self.zap:
            scanners[ZAP_SCANNER] = self.zap_version()
            tags.append(TAG_DAST)
        features = {protocol.FEATURE_SCANNERS: scanners, protocol.FEATURE_TAGS_SUPPORTED: tags,
                    protocol.FEATURE_SCANNER_DATA: mode, protocol.FEATURE_VOLUMES: [],
                    protocol.FEATURE_ISOLATION: self.identity.isolation}
        dates = self.scanner_data_dates(mode)
        if dates:
            features[protocol.FEATURE_SCANNER_DATA_UPDATED] = dates
        return features

    def scanner_data_dates(self, mode=None):
        """Part 4.3, `features.scanner_data_updated`: in `cache` mode the time of each complete live generation this
        runner made; in `volume` mode what the scanner data updater recorded in `data_dir`; in `none` mode nothing. A
        failure to read gives nothing (the dashboard then shows no age), never a refusal."""
        mode = mode or self.effective_scanner_data()
        try:
            if mode == protocol.SCANNER_DATA_CACHE:
                return datacache.announced(self.cache.generation_dates())
            if mode == protocol.SCANNER_DATA_VOLUME:
                return datacache.announced(datacache.updater_dates(self.data_dir))
        except Exception:  # nothing announced routes as before (F9): it must not take the features down
            log.warning('The age of the scanner data could not be read; none is announced.', exc_info=True)
        return {}

    def zap_version(self):
        """ZAP's version, from the name of its jar in `zap_dir` (`zap-2.16.1.jar`); `unknown` when there is none."""
        try:
            names = sorted(os.listdir(self.zap_dir))
        except OSError:
            names = []
        for name in names:
            found = _ZAP_JAR.match(name)
            if found:
                return found.group(1)[:40]
        return 'unknown'

    def maintenance_due(self, feed_mode):
        """Whether `maintain` has something to do (a few stats, nothing started): `cache` mode, the dashboard said it is
        not in feed mode, no updater status file, and a component with a binary that is missing or a day old."""
        return self.scanner_data == protocol.SCANNER_DATA_CACHE and bool(self.cache.due_components(feed_mode))

    def maintain(self, feed_mode, should_stop):
        """Idle work (`Executor.maintain`): in `cache` mode, refresh the scanner data that is older than a day. Nothing
        is requested unless the dashboard said it is not in feed mode. Blocks until done or stopped: the agent calls it
        in a thread of its own, one at a time, and a job may run meanwhile."""
        if self.scanner_data == protocol.SCANNER_DATA_CACHE:
            self.cache.maintain(feed_mode, should_stop)

    # -- admission ------------------------------------------------------------------------------------------------------

    def admit(self, job):
        if self.tainted:
            _refuse(protocol.REASON_EXECUTOR_ERROR)
        steps, _credentials, _files = self._plan(job)
        for step in steps:
            self._check_destinations(step)

    def _check_destinations(self, step):
        """Design 9.6: Refusal (`destination_refused`) when a host the step reaches resolves to an address this runner
        may not reach. Only the host goes to the runner's own log, never the address with its path."""
        if step.public_urls:
            try:
                self.public_guard.check_urls(step.public_urls)
            except netguard.DestinationRefused as refused:
                log.error('Step %s: the host %s resolves to a private or local address; a clone without a credential '
                          'is never allowed to reach one.', step.name, refused.host)
                _refuse(protocol.REASON_DESTINATION_REFUSED)
        if not step.guard_urls:
            return
        try:
            self.guard.check_urls(step.guard_urls)
        except netguard.DestinationRefused as refused:
            log.error('Step %s: the host %s resolves to a private or local address; allow_private_targets or '
                      'allowed_target_cidrs would open it.', step.name, refused.host)
            _refuse(protocol.REASON_DESTINATION_REFUSED)

    def _plan(self, job):
        """The steps as this executor will run them, its credentials and its files; Refusal for anything it does not run
        (6.3, 7.2, 9.1)."""
        if not isinstance(job, dict):
            _refuse()
        info = job.get(protocol.JOB_INFO)
        kind = protocol.JOB_KIND_REPOSITORY
        if info is not None:
            if not isinstance(info, dict):
                _refuse()
            kind = info.get(protocol.JOB_INFO_KIND, protocol.JOB_KIND_REPOSITORY)
        if kind not in (protocol.JOB_KIND_REPOSITORY, protocol.JOB_KIND_DAST) \
                or (kind == protocol.JOB_KIND_DAST and not self.zap):
            _refuse()           # a DAST job needs the ZAP image (7.2)
        dast = kind == protocol.JOB_KIND_DAST
        images = job.get(protocol.JOB_IMAGES)
        if images is not None and (not isinstance(images, dict)
                                   or set(images) - {protocol.IMAGE_ZAP, protocol.IMAGE_BUILD}
                                   or any(v is not None for v in images.values())):
            # The build image never runs here (7.3); ZAP runs from the image this runner is in, so an answer that names
            # another ZAP image asks for something this runner cannot give.
            _refuse()
        files = self._files(job.get(protocol.JOB_FILES) or [], dast)
        credentials = self._credentials(job.get(protocol.JOB_CREDENTIALS, []))
        volumes = self._volumes(job.get(protocol.JOB_VOLUMES, []))
        steps = job.get(protocol.JOB_STEPS)
        if not isinstance(steps, list) or not steps or len(steps) > MAX_STEPS:
            _refuse()
        names = set()
        planned = []
        places = {}
        for raw in steps:
            step = self._step(raw, credentials, volumes, files, dast, places)
            if step.name in names:
                _refuse()
            names.add(step.name)
            planned.append(step)
        if dast:
            self._link_copy_steps(planned, places)
        return planned, credentials, files

    def _files(self, raw, dast):
        """The answer's `files` (a DAST job's API document), by name: each a directory under `file_roots` with its
        files. Refusal outside a DAST job, or for anything this executor does not know."""
        if not isinstance(raw, list) or (raw and not dast):
            _refuse()
        files = {}
        for item in raw:
            if not isinstance(item, dict):
                _refuse()
            name = item.get(protocol.FILE_NAME)
            content = item.get(protocol.FILE_FILES)
            if not isinstance(name, str) or not name or name in files or not isinstance(content, dict) or not content:
                _refuse()
            for file_name, value in content.items():
                if not isinstance(file_name, str) or not isinstance(value, str) \
                        or file_name in ('', os.curdir, os.pardir) or os.sep in file_name or '\x00' in file_name \
                        or len(file_name) > 64 or len(value.encode('utf-8')) > MAX_CREDENTIAL_FILE_BYTES:
                    _refuse()
            path = _clean_absolute(item.get(protocol.FILE_PATH))
            if path is None or not any(_inside(path, root) for root in self.file_roots) \
                    or any(_inside(path, root) or _inside(root, path)
                           for root in self.work_roots + (self.data_dir, self.commands_dir)) \
                    or any(_inside(path, other['path']) or _inside(other['path'], path) for other in files.values()):
                _refuse()
            files[name] = {'files': dict(content), 'path': path,
                           'mode': self._credential_mode(item.get(protocol.FILE_MODE))}
        return files

    def _link_copy_steps(self, planned, places):
        """A DAST job's two copy steps, once every step is read: `runner-tools` fills a volume that is bound only
        read-only at `commands_dir`, and comes before every step that binds it; `zap-home-seed` copies into the one place
        another step binds its volume at, which must be ZAP's home."""
        tools = {}
        for index, step in enumerate(planned):
            if step.command == protocol.COMMAND_RUNNER_TOOLS:
                tools.setdefault(step.copy_volume, index)
        for index, step in enumerate(planned):
            for volume in step.tools_volumes:
                if volume not in tools or tools[volume] > index:
                    _refuse()   # bound at the commands, but not what `runner-tools` fills (or filled later)
        for volume in tools:
            if places.get(volume):
                _refuse()       # the commands' volume bound as a work directory too
        for step in planned:
            if step.command != protocol.COMMAND_ZAP_HOME_SEED:
                continue
            bound = places.get(step.copy_volume) or set()
            if bound != {self.zap_home_dir}:
                _refuse()       # the seed must land in ZAP's home, the one place its volume is bound
            step.argv = [COPY_PROGRAM, '-R'] + [os.path.join(self.zap_home_seed_dir, name)
                                                for name in step.copy_sources] + [self.zap_home_dir + os.sep]

    def _credentials(self, raw):
        if not isinstance(raw, list):
            _refuse()
        credentials = {}
        for item in raw:
            if not isinstance(item, dict):
                _refuse()
            name = item.get(protocol.CREDENTIAL_NAME)
            files = item.get(protocol.CREDENTIAL_FILES)
            if name not in CREDENTIAL_COMMANDS or name in credentials or not isinstance(files, dict):
                _refuse()
            for file_name, value in files.items():
                if not isinstance(file_name, str) or not isinstance(value, str) \
                        or file_name in ('', os.curdir, os.pardir) or os.sep in file_name or '\x00' in file_name \
                        or len(file_name) > 64 or len(value.encode('utf-8')) > MAX_CREDENTIAL_FILE_BYTES:
                    _refuse()
            path = self._credential_path(item.get(protocol.CREDENTIAL_PATH))
            if path is None or any(_inside(path, other['path']) or _inside(other['path'], path)
                                   for other in credentials.values()):
                _refuse()       # outside the credential roots, or one credential's directory inside another's
            credentials[name] = {'files': dict(files), 'path': path,
                                 'mode': self._credential_mode(item.get(protocol.CREDENTIAL_MODE))}
        return credentials

    def _credential_path(self, value):
        """The credential directory the answer names, when it lies under one of the credential roots and outside the
        work directories, the data directory and the commands; None otherwise."""
        path = _clean_absolute(value)
        if path is None or not any(_inside(path, root) for root in self.credential_roots):
            return None
        if any(_inside(path, root) or _inside(root, path)
               for root in self.work_roots + (self.data_dir, self.commands_dir)):
            return None
        return path

    @staticmethod
    def _credential_mode(value):
        """The files' mode: `0` and three octal digits with read bits only (the owner's among them)."""
        if value is None:
            return DEFAULT_CREDENTIAL_MODE
        if not isinstance(value, str) or len(value) != 4 or value[0] != '0' \
                or not all(ch in '01234567' for ch in value[1:]):
            _refuse()
        mode = int(value, 8)
        if mode & ~CREDENTIAL_MODE_ALLOWED_BITS or not mode & 0o400:
            _refuse()
        return mode

    def _credential_root(self, path):
        """The credential root (or, for a job file, the file root) `path` lies under."""
        for root in self.credential_roots + self.file_roots:
            if _inside(path, root):
                return root
        raise OSError(errno.EINVAL, 'outside the credential roots')

    def _credential_dir(self, path):
        """The real place of a credential directory: under the real path of its root (the image may make a root a
        link, as Debian's /var/run is), the rest taken as it is."""
        root = self._credential_root(path)
        relative = os.path.relpath(path, root)
        real_root = os.path.realpath(root)
        return real_root, (real_root if relative == os.curdir else os.path.join(real_root, relative))

    @staticmethod
    def _volumes(raw):
        """The answer's `volumes`, by name; Refusal for anything this executor does not know."""
        if not isinstance(raw, list):
            _refuse()
        volumes = {}
        for item in raw:
            if not isinstance(item, dict):
                _refuse()
            name = item.get(protocol.VOLUME_NAME)
            kind = item.get(protocol.VOLUME_TYPE)
            if not isinstance(name, str) or not name or name in volumes \
                    or kind not in (protocol.VOLUME_TYPE_SCRATCH, protocol.VOLUME_TYPE_PROVIDED):
                _refuse()
            volumes[name] = item
        return volumes

    def _step(self, raw, credentials, volumes, files=None, dast=False, places=None):
        files = files or {}
        places = {} if places is None else places
        if not isinstance(raw, dict):
            _refuse()
        name = raw.get(protocol.STEP_NAME)
        if not isinstance(name, str) or not 0 < len(name) <= STEP_NAME_MAX_CHARS \
                or not all(ch.isascii() and (ch.isalnum() or ch in '-_.') for ch in name):
            _refuse()
        command = raw.get(protocol.STEP_COMMAND)
        if command not in protocol.STEP_COMMANDS or (
                command not in SUPPORTED_COMMANDS and not (dast and command in ZAP_JOB_COMMANDS)):
            _refuse()
        if dast and command == protocol.COMMAND_CHECKOUT:
            _refuse()           # a DAST job clones nothing
        image = raw.get(protocol.STEP_IMAGE, protocol.STEP_IMAGE_RUNNER)
        if image == protocol.IMAGE_ZAP:
            if not dast or command not in (protocol.COMMAND_RUN_SCANNER, protocol.COMMAND_ZAP_HOME_SEED):
                _refuse()       # only the ZAP step and its home seed run in the ZAP image (7.2)
        elif image != protocol.STEP_IMAGE_RUNNER or command == protocol.COMMAND_ZAP_HOME_SEED:
            _refuse()           # a step of the build image (7.3), or a seed outside the ZAP image
        user = raw.get(protocol.STEP_USER)
        # The answer names the user the Kubernetes Job would use (65532 for the runner image's steps, 1000 for the ZAP
        # image's); every step here runs as this runner's one step user.
        expected = {self.scanner_uid, ZAP_UID if image == protocol.IMAGE_ZAP else SCANNER_UID}
        if user is not None and (isinstance(user, bool) or not isinstance(user, int) or user not in expected):
            _refuse()
        if command in ZAP_JOB_COMMANDS:
            return self._copy_step(raw, name, command, image, volumes)
        program = os.path.join(self.commands_dir, command)
        if not os.path.isfile(program) or not os.access(program, os.X_OK):
            _refuse()           # the image does not carry the command
        args = raw.get(protocol.STEP_ARGS, [])
        if not isinstance(args, list) or len(args) > MAX_ARGS or not all(
                isinstance(arg, str) and '\x00' not in arg and len(arg) <= MAX_ARG_CHARS for arg in args):
            _refuse()
        args = list(args)
        if command == protocol.COMMAND_UPLOAD_REPORT:
            args = self._callback_args(args)
        env = raw.get(protocol.STEP_ENV, {})
        if not isinstance(env, dict) or len(env) > MAX_ENV_ENTRIES:
            _refuse()
        for key, value in env.items():
            if not isinstance(key, str) or not key or not (key[0].isalpha() or key[0] == '_') \
                    or not all(ch.isascii() and (ch.isalnum() or ch == '_') for ch in key) \
                    or key in REFUSED_ENV_NAMES or key.startswith(REFUSED_ENV_PREFIXES) \
                    or not isinstance(value, str) or '\x00' in value or len(value) > MAX_ENV_VALUE_CHARS:
                _refuse()
        cwd = raw.get(protocol.STEP_WORKING_DIR)
        cwd = self.workspace_dir if cwd is None else self._work_path(cwd, allow_root=True)
        if cwd is None:
            _refuse()
        named = raw.get(protocol.STEP_CREDENTIALS, [])
        if not isinstance(named, list) or len(set(named)) != len(named):
            _refuse()
        zap_step = image == protocol.IMAGE_ZAP
        for credential in named:
            if credential not in credentials or command not in CREDENTIAL_COMMANDS.get(credential, ()):
                _refuse()
            if credential == protocol.CREDENTIAL_DAST_LOGIN and not zap_step:
                _refuse()       # the scan login is the ZAP step's alone
            if self._credential_files(credential, credentials[credential]['files']):
                root = self._credential_root(credentials[credential]['path'])
                if not os.path.isdir(root):
                    _refuse()   # the runner offers no place for the step's credential files
        links, dirs = [], []
        mounts = raw.get(protocol.STEP_MOUNTS, [])
        if not isinstance(mounts, list):
            _refuse()
        step = _Step(name, command, [program] + args, self._environment(command, env), cwd, list(named), links, dirs,
                     image=image)
        for mount in mounts:
            if dast and self._dast_mount(mount, volumes, files, step, places):
                continue
            self._mount(mount, volumes, links, dirs)
        for file_name in step.files:
            if not os.path.isdir(self._credential_root(files[file_name]['path'])):
                _refuse()       # the runner offers no place for the step's job files
        if command == protocol.COMMAND_CHECKOUT and not self._carries_clone_token(named, credentials):
            step.public_urls = [self._clone_address(args)]
        if zap_step:
            step.guard_urls = self._zap_destinations(args, credentials if protocol.CREDENTIAL_DAST_LOGIN in named
                                                     else {})
        return step

    @staticmethod
    def _carries_clone_token(named, credentials):
        """Whether a checkout step is handed a clone token (`_prepare_step` sets `CLONE_TOKEN_ENV` from exactly this
        value). Naming the `clone` credential is not enough: the dashboard names it for a tokenless job too, with no
        `token` file (MS-PUBLIC-01 review, finding 1), and such a step is a clone without a credential."""
        if protocol.CREDENTIAL_CLONE not in named:
            return False
        token = credentials[protocol.CREDENTIAL_CLONE]['files'].get(protocol.CREDENTIAL_TOKEN_FILE)
        return bool(token and token.strip())

    @staticmethod
    def _clone_address(args):
        """The `--uri` of a checkout step that has no clone credential (MS-PUBLIC-01); Refusal when it is missing or is
        not an http(s) address with a host, so the guard is never skipped for an address it cannot read."""
        address = None
        for index, arg in enumerate(args):
            if arg == '--uri' and index + 1 < len(args):
                address = args[index + 1]
            elif arg.startswith('--uri='):
                address = arg[len('--uri='):]
        if netguard.host_and_port(address)[0] is None:
            _refuse(protocol.REASON_DESTINATION_REFUSED)
        return address

    def _dast_mount(self, mount, volumes, files, step, places):
        """A DAST job's bindings that `_mount` does not know; True when `mount` was one of them (taken), False to leave
        it to `_mount`. A scratch volume bound at exactly ZAP's work directory or home is that directory (it is emptied
        with the other work directories); the ZAP step's binding of the runner's commands is read-only at
        `commands_dir`; a job file's binding is read-only at the file's own directory."""
        if not isinstance(mount, dict) or set(mount) - {protocol.MOUNT_VOLUME, protocol.MOUNT_SUB_PATH,
                                                        protocol.MOUNT_PATH, protocol.MOUNT_READ_ONLY}:
            return False
        name = mount.get(protocol.MOUNT_VOLUME)
        path = mount.get(protocol.MOUNT_PATH)
        if not isinstance(name, str) or not isinstance(path, str) or protocol.MOUNT_SUB_PATH in mount:
            return False
        if name in files:
            if path != files[name]['path'] or mount.get(protocol.MOUNT_READ_ONLY) is not True \
                    or step.image != protocol.IMAGE_ZAP or name in step.files:
                _refuse()
            step.files.append(name)
            return True
        volume = volumes.get(name)
        if volume is None or volume.get(protocol.VOLUME_TYPE) != protocol.VOLUME_TYPE_SCRATCH:
            return False
        if path in self.zap_roots:
            if mount.get(protocol.MOUNT_READ_ONLY) or step.image != protocol.IMAGE_ZAP:
                _refuse()
            step.dirs.append(path)
            places.setdefault(name, set()).add(path)
            return True
        if path == self.commands_dir:
            if mount.get(protocol.MOUNT_READ_ONLY) is not True or step.image != protocol.IMAGE_ZAP:
                _refuse()       # the commands are the runner's, read-only, and only the ZAP step needs them bound
            step.tools_volumes.append(name)
            return True
        where = self._work_path(path)
        if where is not None:
            places.setdefault(name, set()).add(where)
        return False

    def _copy_step(self, raw, name, command, image, volumes):
        """`runner-tools` or `zap-home-seed` (design 7.2): `-R`? the sources, then the place of its one binding with a
        trailing `/`, the Job path's `cp` arguments. No credential, no variable, no working directory of its own.
        `runner-tools` copies files of `commands_dir` (nothing is run: they are there); `zap-home-seed` copies entries
        of the image's home (`zap_home_dir/<name>`), which the executor takes from `zap_home_seed_dir`."""
        if raw.get(protocol.STEP_CREDENTIALS) or raw.get(protocol.STEP_ENV) \
                or raw.get(protocol.STEP_WORKING_DIR) is not None:
            _refuse()
        mounts = raw.get(protocol.STEP_MOUNTS)
        if not isinstance(mounts, list) or len(mounts) != 1 or not isinstance(mounts[0], dict) \
                or set(mounts[0]) - {protocol.MOUNT_VOLUME, protocol.MOUNT_PATH, protocol.MOUNT_READ_ONLY} \
                or mounts[0].get(protocol.MOUNT_READ_ONLY):
            _refuse()
        volume_name = mounts[0].get(protocol.MOUNT_VOLUME)
        volume = volumes.get(volume_name) if isinstance(volume_name, str) else None
        target = _clean_absolute(mounts[0].get(protocol.MOUNT_PATH))
        if volume is None or volume.get(protocol.VOLUME_TYPE) != protocol.VOLUME_TYPE_SCRATCH or target is None:
            _refuse()
        args = raw.get(protocol.STEP_ARGS)
        if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
            _refuse()
        if command == protocol.COMMAND_ZAP_HOME_SEED:
            if len(args) < 3 or args[0] != '-R' or not os.access(COPY_PROGRAM, os.X_OK):
                _refuse()
            sources, home = args[1:-1], self.zap_home_dir
        else:
            if len(args) < 2:
                _refuse()
            sources, home = args[:-1], self.commands_dir
        if args[-1] != target + '/':
            _refuse()
        names = []
        for source in sources:
            entry = os.path.basename(source)
            if _clean_absolute(source) is None or os.path.dirname(source) != home or entry in names \
                    or entry in ('', os.curdir, os.pardir):
                _refuse()
            names.append(entry)
            if command == protocol.COMMAND_RUNNER_TOOLS and not os.path.isfile(os.path.join(self.commands_dir, entry)):
                _refuse()       # the runner does not carry what the ZAP step will run
            if command == protocol.COMMAND_ZAP_HOME_SEED \
                    and not os.path.isdir(os.path.join(self.zap_home_seed_dir, entry)):
                _refuse()       # the seed copy of the ZAP image's home is missing (`runner-dast-home`)
        step = _Step(name, command, [], self._environment(command, {}), self.workspace_dir, [], [], [], image=image)
        step.local = command == protocol.COMMAND_RUNNER_TOOLS
        step.copy_volume = volume_name
        step.copy_sources = names
        return step

    def _zap_destinations(self, args, credentials):
        """The URLs the ZAP step reaches, read from its arguments: the target or the API document address (`-t`), the
        API scan's origin (`-O`), the login check address (`--zap-auth-check=`), and the scan login's token endpoint
        (its `token_url` file). A `-t` that is a file (a repository document) is no address and is skipped."""
        urls = []
        scanner = args[args.index('--') + 1:] if '--' in args else []
        for flag in ('-t', '-O'):
            for index, arg in enumerate(scanner[:-1]):
                if arg == flag:
                    urls.append(scanner[index + 1])
        prefix = '--zap-auth-check='
        urls.extend(arg[len(prefix):] for arg in (args[:args.index('--')] if '--' in args else args)
                    if arg.startswith(prefix))
        login = credentials.get(protocol.CREDENTIAL_DAST_LOGIN)
        if login is not None and isinstance(login['files'].get(DAST_LOGIN_TOKEN_URL_FILE), str):
            urls.append(login['files'][DAST_LOGIN_TOKEN_URL_FILE].strip())
        return [url for url in urls if netguard.host_and_port(url)[0] is not None]

    def _callback_args(self, args):
        """The upload step's `--callback-base` is the runner's own address, put in front of the step's arguments. The
        job answer never names one (9.6: the runner sends a report to no address a job names); one that does is
        refused."""
        flag = protocol.UPLOAD_CALLBACK_FLAG
        if not self.callback_url or any(arg == flag or arg.startswith(flag + '=') for arg in args):
            _refuse()
        return [flag, self.callback_url] + list(args)

    def _environment(self, command, step_env):
        env = {key: self.base_environ[key] for key in PASSED_ENVIRONMENT if key in self.base_environ}
        env['HOME'] = self.tmp_dir
        env.update(FIXED_ENVIRONMENT)
        env.update(step_env)
        if command == protocol.COMMAND_UPLOAD_REPORT and self.ca_file:
            env['SSL_CERT_FILE'] = self.ca_file
        return env

    def _work_path(self, value, allow_root=False):
        """The real place of `value` when it lies in the work directories (directly, or through a link the image
        made); None otherwise."""
        path = _clean_absolute(value)
        if path is None:
            return None
        for root in self.work_roots:
            if _inside(path, root) and (allow_root or path != root):
                return path
        if os.path.islink(path):
            real = os.path.realpath(path)
            for root in self.work_roots:
                if _inside(real, root) and (allow_root or real != root):
                    return real
        return None

    def _mount(self, mount, volumes, links, dirs):
        """A step's binding: the two work directories by word; a `scratch` volume as a directory of the job inside them
        (the Job path's emptyDir); the scanner database (`provided`) as a read-only link to `data_dir`. Any other
        `provided` volume is one this runner does not supply (`features.volumes` is empty), and a binding outside the
        work directories has no place here: both are refused."""
        if mount in (protocol.MOUNT_WORKSPACE, protocol.MOUNT_TMP):
            return
        if not isinstance(mount, dict) or set(mount) - {protocol.MOUNT_VOLUME, protocol.MOUNT_SUB_PATH,
                                                        protocol.MOUNT_PATH, protocol.MOUNT_READ_ONLY}:
            _refuse()
        where = self._work_path(mount.get(protocol.MOUNT_PATH))
        if where is None:
            _refuse()           # a binding outside the work directories
        name = mount.get(protocol.MOUNT_VOLUME)
        volume = volumes.get(name) if isinstance(name, str) else None
        if volume is None:
            _refuse()           # a volume the answer does not declare
        if volume.get(protocol.VOLUME_TYPE) == protocol.VOLUME_TYPE_SCRATCH:
            if protocol.MOUNT_SUB_PATH in mount:
                _refuse()
            dirs.append(where)
            return
        source = volume.get(protocol.VOLUME_SOURCE)
        if name == protocol.VOLUME_SCANNER_DB and isinstance(source, dict) \
                and source.get(protocol.SOURCE_KIND) == protocol.SOURCE_KIND_PVC:
            sub_path = mount.get(protocol.MOUNT_SUB_PATH)
            mode = self.effective_scanner_data()
            allowed = protocol.SCANNER_DB_SUB_PATHS + ((protocol.SCANNER_DB_SUB_PATH_GRYPE,)
                                                       if mode == protocol.SCANNER_DATA_CACHE else ())
            if sub_path not in allowed or mount.get(protocol.MOUNT_READ_ONLY) is not True \
                    or mode == protocol.SCANNER_DATA_NONE or not os.path.isdir(self.data_dir):
                _refuse()
            if mode == protocol.SCANNER_DATA_CACHE:
                # A cache runner binds only data it holds complete: no scan starts against a cache that has none. The
                # binding is the generation directory the link resolves to now, never the link: a refresh that switches
                # the link in the middle of the scan cannot change what the scan reads.
                component = datacache.SUB_PATH_COMPONENTS.get(sub_path)
                target = self.cache.resolve(component) if component is not None else None
                if target is None:
                    _refuse()
            else:
                target = os.path.join(self.data_dir, sub_path)
                if os.path.islink(target):
                    target = os.path.realpath(target)      # the updater's link, read once for the same reason
            links.append((where, target))
            return
        _refuse()

    @staticmethod
    def _credential_files(credential, files):
        """The files of `credential` that are written to its directory (the token of clone and callback is not)."""
        if credential in TOKEN_ENV_BY_CREDENTIAL:
            return {k: v for k, v in files.items() if k != protocol.CREDENTIAL_TOKEN_FILE}
        return dict(files)

    # -- running --------------------------------------------------------------------------------------------------------

    def start(self, job, sink):
        if self.tainted:
            _refuse(protocol.REASON_EXECUTOR_ERROR)
        current = self._current
        if current is not None and current.thread is not None and current.thread.is_alive():
            _refuse(protocol.REASON_EXECUTOR_ERROR)
        steps, credentials, files = self._plan(job)
        handle = _Job(job.get(protocol.JOB_ID), steps, credentials, sink, files)
        try:
            if not self._stop_processes(handle):
                self._taint(handle)
                _refuse(protocol.REASON_EXECUTOR_ERROR)
            try:
                self._reset_work_dirs()
            except OSError:
                self._taint(handle)
                raise
            handle.thread = threading.Thread(target=self._run_job, args=(handle,), daemon=True,
                                             name=f'in-process-job-{handle.job_id}')
            self._current = handle
            handle.thread.start()
        except BaseException:
            self._clear(handle)
            raise
        return handle

    def poll(self, handle):
        return handle.status or Status.running()

    def cancel(self, handle):
        with handle.lock:
            handle.cancel_event.set()
        thread = handle.thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(self.kill_grace + self.kill_verify + DRAIN_AFTER_EXIT_SECONDS + 5)
            if thread.is_alive():
                log.error('Job %s: the step did not stop in time.', handle.job_id)
                if not self._stop_processes(handle):
                    self._taint(handle)
                thread.join(self.kill_grace + self.kill_verify + 5)

    def cleanup(self, handle):
        if handle.thread is not None and handle.thread.is_alive():
            self.cancel(handle)
        self._clear(handle)

    def reap_orphans(self):
        """At start-up: a runner killed in the middle of a job left its processes (only the scanner user's can be
        told apart from others), its credential files and its work directories. A credential root is emptied whole
        when it is a mount of its own (the Compose file's tmpfs: nothing but jobs' credentials is there)."""
        orphan = _Job(None, [], {}, None)
        for root in self.credential_roots + self.file_roots:
            real = os.path.realpath(root)
            if os.path.isdir(real) and (self.wipe_credential_roots or os.path.ismount(real)):
                orphan.secret_dirs.add(real)
        self._clear(orphan)

    def _clear(self, handle):
        """Stop the job's processes, empty its credential directories and work directories; when that cannot be done
        or verified, the runner takes no new job (6.3, clean-up between jobs)."""
        if not self._stop_processes(handle):
            self._taint(handle)
        for directory in sorted(handle.secret_dirs):
            self._remove_secret_dir(directory)
        handle.secret_dirs.clear()
        try:
            self._reset_work_dirs()
        except OSError:
            log.exception('Job %s: the work directories could not be emptied.', handle.job_id)
            self._taint(handle)

    def _taint(self, handle):
        if not self.tainted:
            self.tainted = True
            log.error('Processes of job %s could not be stopped; the runner takes no new job and stops.',
                      handle.job_id)
            try:
                self._on_unverified()
            except Exception:
                log.exception('Stopping the runner failed.')

    def _run_job(self, handle):
        status = None
        try:
            for step in handle.steps:
                if handle.cancel_event.is_set():
                    break
                if step.local:
                    self._record_local_step(handle, step)
                    continue
                try:
                    self._check_destinations(step)          # again, as close to the step as the runner can
                except Refusal as refused:
                    handle.sink.stage(step.name, {'started_at': utc_stamp(), 'finished_at': utc_stamp(),
                                                  'exit_code': None, 'reason': STAGE_ERROR})
                    status = Status.failed(refused.reason)
                    break
                code, verified = self._run_step(handle, step)
                self._clear_step_secrets(handle, step)
                if not verified:
                    self._taint(handle)
                    status = Status.failed(protocol.REASON_EXECUTOR_ERROR)
                    break
                if handle.cancel_event.is_set():
                    break
                if code is None:
                    status = Status.failed(protocol.REASON_EXECUTOR_ERROR)
                    break
                if code != 0:
                    status = Status.failed(protocol.REASON_STEP_FAILED)
                    break
            else:
                status = Status.success()
            if status is None:
                status = Status.failed(protocol.REASON_STEP_FAILED)   # cancelled; the loop reports the cancellation
        except Exception:
            log.exception('Job %s: the executor failed while running it.', handle.job_id)
            if not self._stop_processes(handle):
                self._taint(handle)
            status = Status.failed(protocol.REASON_EXECUTOR_ERROR)
        finally:
            handle.status = status or Status.failed(protocol.REASON_EXECUTOR_ERROR)

    @staticmethod
    def _record_local_step(handle, step):
        """`runner-tools`: what it copies on the Job path is in `commands_dir` already (checked when the job was
        planned), so it is recorded as done, with one line saying so, and no process is started."""
        started = utc_stamp()
        handle.sink.stage(step.name, {'started_at': started, 'finished_at': None, 'exit_code': None, 'reason': None})
        handle.sink.log(step.name, ['runner-tools: the runner\'s commands are in place in this runner '
                                    '(' + ', '.join(step.copy_sources) + ').'])
        handle.sink.stage(step.name, {'finished_at': utc_stamp(), 'exit_code': 0, 'reason': STAGE_COMPLETED})

    def _run_step(self, handle, step):
        """Run one step to its end: `(exit code, verified)`. The exit code is None when the step could not be started;
        `verified` says that no process of the job is left after it."""
        sink = handle.sink
        try:
            self._prepare_step(handle, step)
        except OSError:
            log.exception('Job %s: step %s could not be prepared.', handle.job_id, step.name)
            sink.stage(step.name, {'started_at': utc_stamp(), 'finished_at': utc_stamp(), 'exit_code': None,
                                   'reason': STAGE_ERROR})
            return None, self._stop_processes(handle)
        with handle.lock:
            if handle.cancel_event.is_set():
                return None, True
            try:
                process = subprocess.Popen(
                    step.argv, cwd=step.cwd, env=step.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, close_fds=True, start_new_session=True, umask=STEP_UMASK,
                    **self.identity.popen_kwargs())
            except (OSError, subprocess.SubprocessError, ValueError):
                log.exception('Job %s: step %s could not be started.', handle.job_id, step.name)
                sink.stage(step.name, {'started_at': utc_stamp(), 'finished_at': utc_stamp(), 'exit_code': None,
                                       'reason': STAGE_ERROR})
                return None, True
            handle.process = process
            handle.leaders.add(process.pid)
        sink.stage(step.name, {'started_at': utc_stamp(), 'finished_at': None, 'exit_code': None, 'reason': None})
        verified = False
        try:
            self._pump(handle, step, process)
        finally:
            # The step's own process is not reaped before this: while it is a zombie its id cannot be handed out
            # again, so the session and group it names are still only the job's.
            verified = self._stop_processes(handle)
            process.stdout.close()
            code = process.wait()
            with handle.lock:
                handle.process = None
                if verified:
                    handle.leaders.clear()
        exit_code = 128 - code if code < 0 else code
        if handle.cancel_event.is_set() and code < 0:
            reason = STAGE_CANCELLED
        else:
            reason = STAGE_COMPLETED if code == 0 else STAGE_ERROR
        sink.stage(step.name, {'finished_at': utc_stamp(), 'exit_code': exit_code, 'reason': reason})
        return exit_code, verified

    def _pump(self, handle, step, process):
        """Pass the step's output on, line by line, until it ends (or is cancelled); never more than the output limit,
        and the pipe is always drained so the step never blocks on it."""
        fd = process.stdout.fileno()
        pending = bytearray()
        forwarded = 0
        exited_at = None
        while not handle.cancel_event.is_set():
            ready, _, _ = select.select([fd], [], [], SELECT_SECONDS)
            if ready:
                chunk = os.read(fd, READ_CHUNK_BYTES)
                if not chunk:
                    break
                pending += chunk
                forwarded = self._forward(handle, step, pending, forwarded)
            if _has_exited(process):
                exited_at = exited_at or time.monotonic()
                if time.monotonic() - exited_at >= DRAIN_AFTER_EXIT_SECONDS:
                    break
        if pending:
            pending += b'\n'
            self._forward(handle, step, pending, forwarded)

    def _forward(self, handle, step, pending, forwarded):
        """Pass the complete lines of `pending` on (and remove them from it) while the step's output is within the
        output limit; past it they are read and dropped. The trace says once that the limit was reached (4.5)."""
        lines = []
        start = 0
        while True:
            cut = pending.find(b'\n', start)
            if cut < 0:
                if len(pending) - start < LINE_MAX_BYTES:
                    break
                end = following = start + LINE_MAX_BYTES
            else:
                end, following = cut, cut + 1
            if forwarded <= self.output_limit:
                forwarded += end - start + 1
                lines.append(bytes(pending[start:end]).rstrip(b'\r').decode('utf-8', errors='replace'))
            start = following
        del pending[:start]
        if lines:
            handle.sink.log(step.name, lines)
        return forwarded

    # -- step preparation and its secrets -------------------------------------------------------------------------------

    def _owner(self, path):
        self.identity.chown(path)

    def _root_of(self, path):
        for root in self.work_roots:
            if _inside(path, root):
                return root
        raise OSError(errno.EINVAL, 'outside the work directories')

    def _prepare_step(self, handle, step):
        """Before the step, while none of the job's processes runs: its working directory, its bindings and its
        credential files."""
        _make_dirs(self._root_of(step.cwd), step.cwd, self._owner)
        for where, target in step.links:
            root = self._root_of(where)
            _make_dirs(root, os.path.dirname(where), self._owner)
            try:
                if os.path.islink(where) and os.readlink(where) == target:
                    continue
            except OSError:
                pass
            _remove_entry(where)
            os.symlink(target, where)
        for where in step.dirs:
            _make_dirs(self._root_of(where), where, self._owner)
        for credential in step.credentials:
            entry = handle.credentials[credential]
            files = self._credential_files(credential, entry['files'])
            token = entry['files'].get(protocol.CREDENTIAL_TOKEN_FILE)
            env_name = TOKEN_ENV_BY_CREDENTIAL.get(credential)
            if env_name and token:
                step.env[env_name] = token.strip()
            if files:
                self._write_secret_dir(handle, entry['path'], files, entry['mode'])
        for file_name in step.files:
            # A DAST job's API document: not secret, but written and removed the same way, for this step only.
            entry = handle.files[file_name]
            self._write_secret_dir(handle, entry['path'], entry['files'], entry['mode'])

    def _write_secret_dir(self, handle, path, files, mode=DEFAULT_CREDENTIAL_MODE):
        """The credential's files, in `mode` and the step user's, in a directory only the runner can write to: the
        job's `path`, made under its credential root (no part of it may be a link)."""
        real_root, directory = self._credential_dir(path)
        if any(_inside(directory, root) or _inside(root, directory) for root in self.work_roots + (self.data_dir,)):
            raise OSError(errno.EPERM, 'a credential directory inside the work or data directories')
        if directory != real_root:
            _make_dirs(real_root, os.path.dirname(directory), lambda _path: None, mode=0o755)
        handle.secret_dirs.add(directory)
        if os.path.lexists(directory):
            if not stat.S_ISDIR(os.lstat(directory).st_mode):
                raise OSError(errno.ENOTDIR, 'not a directory')
            _empty_dir(directory)
        else:
            os.mkdir(directory, 0o700)
        os.chmod(directory, 0o700 if self.identity.isolation == protocol.ISOLATION_NONE else 0o755)
        for file_name, value in files.items():
            descriptor = os.open(os.path.join(directory, file_name),
                                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o400)
            try:
                os.write(descriptor, value.encode('utf-8'))
                os.fchmod(descriptor, mode)
                if self.identity.isolation != protocol.ISOLATION_NONE:
                    os.fchown(descriptor, self.identity.step_uid, self.identity.step_gid)
            finally:
                os.close(descriptor)

    def _clear_step_secrets(self, handle, step):
        for credential in step.credentials:
            directory = self._credential_dir(handle.credentials[credential]['path'])[1]
            if directory in handle.secret_dirs:
                self._remove_secret_dir(directory)
                handle.secret_dirs.discard(directory)
            step.env.pop(TOKEN_ENV_BY_CREDENTIAL.get(credential, ''), None)
        for file_name in step.files:
            directory = self._credential_dir(handle.files[file_name]['path'])[1]
            if directory in handle.secret_dirs:
                self._remove_secret_dir(directory)
                handle.secret_dirs.discard(directory)

    @staticmethod
    def _remove_secret_dir(directory):
        """Empty it; the directory itself stays (it may be a mount the image provides)."""
        try:
            _empty_dir(directory)
        except OSError:
            log.exception('A credential directory could not be emptied.')

    def _reset_work_dirs(self):
        for root in self.work_roots:
            _empty_dir(root)
            try:
                self.identity.reclaim(root)
                os.chmod(root, 0o700)
                self._owner(root)
            except PermissionError:
                if self.identity.isolation != protocol.ISOLATION_NONE:
                    raise

    # -- stopping processes ---------------------------------------------------------------------------------------------

    def _job_processes(self, handle):
        """The live processes of the job: the scanner user's (isolation uid), the steps' sessions and process groups,
        their descendants, and (with the subreaper set) the runner's re-parented orphans."""
        # The refresher's download commands run as the runner's own user. With isolation `uid` the clean-up reaches only the
        # scanner user's processes and cannot see them; with isolation `none` (and the subreaper set) it would take every
        # child of the runner for a leftover of the job. They are listed and set aside under the lock their start-up holds.
        with self.cache.spawn_lock:
            processes = self._lister()
            refresher = self.cache.running_pids()
        me = os.getpid()
        excluded = _ancestors(processes, me) | _refresher_processes(processes, refresher)
        uid = self.identity.step_uid
        leaders = set(handle.leaders)
        candidates = [proc for proc in processes if proc.pid not in excluded and uid in proc.uids]
        selected = {proc.pid for proc in candidates
                    if self.identity.owns(proc) or proc.pid in leaders or proc.pgid in leaders
                    or (proc.sid is not None and proc.sid in leaders) or (self._subreaper and proc.ppid == me)}
        children = {}
        for proc in candidates:
            children.setdefault(proc.ppid, []).append(proc.pid)
        frontier = list(selected | (leaders - excluded))
        while frontier:
            for child in children.get(frontier.pop(), ()):
                if child not in selected:
                    selected.add(child)
                    frontier.append(child)
        by_pid = {proc.pid: proc for proc in candidates}
        self._reap(by_pid, selected, leaders, me)
        return [by_pid[pid] for pid in selected if pid in by_pid and not by_pid[pid].zombie]

    @staticmethod
    def _reap(by_pid, selected, leaders, me):
        """Collect the exit status of a dead orphan re-parented to the runner (never a step's own process: its
        Popen does that)."""
        for pid in selected:
            proc = by_pid.get(pid)
            if proc is not None and proc.zombie and proc.ppid == me and pid not in leaders:
                try:
                    os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    pass

    def _signal(self, processes, signum):
        self.identity.kill_all(signum)
        for group in {proc.pgid for proc in processes if proc.pgid > 1 and proc.pgid != os.getpgid(0)}:
            try:
                os.killpg(group, signum)
            except (ProcessLookupError, PermissionError):
                pass
        for proc in processes:
            try:
                os.kill(proc.pid, signum)
            except (ProcessLookupError, PermissionError):
                pass

    def _stop_processes(self, handle):
        """SIGTERM, KILL_GRACE_SECONDS, then SIGKILL until none is left or KILL_VERIFY_SECONDS passed. True when none
        of the job's processes is alive any more (verified by listing them again)."""
        processes = self._job_processes(handle)
        if processes:
            self._signal(processes, signal.SIGTERM)
            deadline = time.monotonic() + self.kill_grace
            while processes and time.monotonic() < deadline:
                time.sleep(KILL_POLL_SECONDS)
                processes = self._job_processes(handle)
        if processes:
            deadline = time.monotonic() + self.kill_verify
            while processes:
                if time.monotonic() >= deadline:
                    log.error('Job %s: %s process(es) are still alive after SIGKILL.', handle.job_id, len(processes))
                    return False
                self._signal(processes, signal.SIGKILL)
                time.sleep(KILL_POLL_SECONDS)
                processes = self._job_processes(handle)
        return True
