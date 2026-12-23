#!/usr/bin/env python3
"""COMPOSE-01 acceptance run: bring the Docker Compose installation up, check it, take it down, write an evidence file.

    python3 scripts/compose_acceptance.py --head "$(git rev-parse HEAD)" --evidence /path/to/acceptance.md

Run it from the repository root on a machine with Docker and the Compose plugin. Python 3.10 or newer, standard library
only: it needs nothing of the application's environment, so it runs on a bare machine. It drives `docker` and
`docker compose` through `subprocess` with argument lists (never a shell string), one named step after another, and
records for each step whether it passed, how long it took and what it saw. A step that fails does not stop the run:
the rest is still tried (a step that needs a failed one is skipped, with the reason), what the script created is
removed, and the evidence file is written last. The exit code is 0 only when no step failed.

What it does to the machine. It creates two Compose projects, both under names it was given (`--project`, default
`appsec-dashboard`; `--restore-project`, default `appsec-dashboard-restore`), and removes exactly those, only if it
found them empty when it started (a project that already has a container, a volume or a network is refused unless
`--reuse` is given, and then nothing of it is ever removed, because the script did not create it). It never removes
a container, volume or network that does not carry the label of a project it created. It leaves images alone.
`--keep` leaves the installation running for inspection.

No secret value is printed or written. The generated secret values are read once (`init export-secrets`), held in
memory only to compare digests and to look for them in command output, and every text that reaches the evidence file
or the screen is cleaned of them first (`SecretStore.scrub`). Counts are reported, never values.

Sign-in steps (`--with-sign-in`, off by default) walk Keycloak's own pages with plain HTTP, the way a browser does:
cookies kept (Keycloak's are `Secure` even over http, and are sent to loopback names as browsers send them), each
form posted to its own `action`, `keycloak.localhost` resolved to 127.0.0.1 by the script itself (no hosts file and no
resolver rule needed). Without the switch they are reported as not run.

Run scan steps (`--with-run-scan`, implies `--with-sign-in`; off by default, and without it the run is the same as
before): after the fixture upload, the runner is registered and online; a stand-in git host starts (test equipment:
scripts/compose_acceptance_git_stand_in.py, in a container of the installation's own runner image on its `runner`
network, removed again before `down`); as the first administrator the script saves a GitLab connection for it with
its CA and a made-up token, creates an Environment with its repository address, and starts one scan per enabled
scanner from the Run scan form (Semgrep and Gitleaks first, Trivy once the runner has downloaded its data). Each must
end `succeeded` with findings; then the runner's log, the stand-in's requests and every log, `docker inspect` and
`compose config` are checked for errors and secret values. No guard of the product is turned off: the connection is
https with a CA the administrator pastes, as for a private GitLab.

DAST steps (`--with-dast`, implies `--with-sign-in`; off by default, and without it the run is the same as before): a
small web application starts as test equipment (scripts/compose_acceptance_dast_target.py, in a container of the runner
image on the `runner` network, removed again before `down`), then `docker compose --profile dast up -d --wait` brings
the DAST runner up. The target is on a private address, which the DAST runner refuses unless its own configuration
opens it: the script sets RUNNER_DAST_ALLOWED_TARGET_CIDRS to the target container's one address (`/32`) in the
environment of that one command, never in a Compose file, and RUNNER_DAST_ALLOW_PRIVATE_TARGETS stays false. As the
first administrator it lists the target's host for the Product, makes an Environment and a ZAP definition (passive), and
starts the scan from the DAST Run scan page. The scan must end `succeeded` on the `dast` runner with ZAP findings on the
Environment; the DAST runner's log and every log, `docker inspect` and `compose config` are checked for errors and
secret values; the profile's containers and the target are removed afterwards. With `--with-run-scan` too, the DAST
steps run right after the runner check and the repository scans run while the DAST runner is online, each checked to
have gone to the runner `compose-runner`.

Threat intelligence steps (`--with-threat-intel`, implies `--with-sign-in`; off by default, and without it the run is
the same as before; INTEL-ON-01): between `compose create` and the first start a watcher starts as test equipment
(scripts/compose_acceptance_egress_watch.py, in a container of the application image on the host network with NET_RAW
alone, listening on the installation's own bridges). After the fixture upload, as the first administrator: the card is on
the Projects page; until then web and scheduler opened no connection to another host and nothing is stored as
downloaded; "Turn on and download now" is posted through the form; the run polls (`--intel-timeout`) until EPSS and KEV
and then the advisories are loaded, asking for /ready and the Projects page all the while; it measures the web
container's memory and /tmp (a sampler inside it, twice a second), the database's growth and the web workers; and it
checks that web then talked to the three hosts of the card and no other. The watcher is removed before `down`. These
steps need the internet; the download is the real one.
"""
from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime
import gzip
import hashlib
import html
import html.parser
import http.cookiejar
import io
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent.parent
COMPOSE_FILE = ROOT / 'deploy' / 'compose' / 'compose.yml'
BUILD_FILE = ROOT / 'deploy' / 'compose' / 'build.compose.yml'
FIXTURE = ROOT / 'tests' / 'fixtures' / 'compose_01_trivy_report.json'

#: How many findings the fixture report must create. A test (tests/test_compose_01_acceptance_script.py) counts the
#: fixture and fails when it differs.
EXPECTED_FINDINGS = 5

DEFAULT_PROJECT = 'appsec-dashboard'
DEFAULT_RESTORE_PROJECT = 'appsec-dashboard-restore'
PROJECT_NAME = re.compile(r'^[a-z0-9][a-z0-9_-]{0,62}$')
COMPOSE_PROJECT_LABEL = 'com.docker.compose.project'
COMPOSE_SERVICE_LABEL = 'com.docker.compose.service'

#: A secret shorter than this is not tracked (a short value would hide ordinary words).
MIN_SECRET_LENGTH = 8
REDACTED = '[redacted]'
HEX64 = re.compile(r'\b[0-9a-fA-F]{64}\b')

#: What the logs of web and scheduler must not hold (gunicorn's kill messages, a read-only root file system).
LOG_FAILURE_PATTERNS = (
    ('worker killed', re.compile(r'WORKER TIMEOUT|was sent SIGKILL|Perhaps out of memory|Worker failed to boot')),
    ('read-only file system', re.compile(r'Read-only file system|Errno 30\b', re.IGNORECASE)),
)
MIGRATION_FAILED = re.compile(r'Failed to run database migrations')

#: Written in the evidence file for every sign-in step when `--with-sign-in` is not given.
SIGN_IN_UNTESTED = (
    'not run: needs --with-sign-in (the walk through Keycloak\'s sign-in pages, the Product, the token and the import).'
)

#: The raw secret values a database backup holds, by name, and why. Any other raw value in the dump fails the step.
#: Keycloak keeps a confidential client's secret in its own database in clear (table `client`, column `secret`), so
#: `pg_dumpall` carries the dashboard client's secret: a backup must be kept like the secrets themselves.
DUMP_MAY_HOLD = {
    'keycloak-client-secret': "Keycloak stores the `dashboard` client's secret in clear in its own database "
                              '(table `client`, column `secret`)',
}

STEP_TITLES = {
    'versions': 'Versions, architecture, HEAD',
    'preflight': 'Pre-flight: project names, empty projects, free port',
    'config': 'docker compose config -q',
    'build': 'Build the application image (timed)',
    'up': 'up -d --wait (timed)',
    'ready_health': '/ready is 200; the scheduler answers /health',
    'secrets_not_exposed': 'No secret value in `compose config` or `docker inspect`',
    'role_not_superuser': 'The application is connected as `dashboard`, which is not a superuser',
    'ports': 'Only the dashboard and Keycloak ports are published, on 127.0.0.1',
    'logs_clean': 'web and scheduler logs: no worker kill, no read-only file system error',
    'first_migration': 'First migration run on an empty database (timed)',
    'second_up': 'A second `up` changes no raw secret',
    'sign_in_first_admin': 'First administrator signs in through Keycloak and changes the temporary password',
    'keycloak_issuer': "Keycloak's discovery document names the expected issuer",
    'create_product_project_token': 'A Product, a Project and an import token, through the interface routes',
    'import_fixture': 'The fixture report is uploaded with Import API v3',
    'stats': 'docker stats of the idle installation',
    'down_up': '`down`, then `up`: data and secret files unchanged',
    'sign_in_after_restart': 'Sign-in with the changed password after `down` and `up`',
    'backup_restore': 'Backup command, then restore into an empty installation',
    'sign_in_after_restore': 'Sign-in with the changed password in the restored installation',
    'logs_clean_final': 'Logs again after every phase: no worker kill, no read-only file system error',
    'removal': '`down -v`: no volume of the project is left',
    # --with-run-scan
    'runner_online': 'The runner is registered and online (in-process executor, scanner data `cache`)',
    'git_stand_in': 'A stand-in git host (test equipment) serves one repository on the `runner` network',
    'connection_and_environment': "A GitLab connection with the stand-in's CA and an Environment with its repository "
                                  'address, through the interface routes',
    'scan_semgrep': 'Run scan with Semgrep, through the interface: the scan ends succeeded',
    'scan_gitleaks': 'Run scan with Gitleaks, through the interface: the scan ends succeeded',
    'scanner_data_ready': 'The runner announces Trivy once its scanner data is downloaded (timed, sizes)',
    'scan_trivy': 'Run scan with Trivy, through the interface: the scan ends succeeded',
    'scan_findings': 'Findings of every enabled scanner are on the Environment',
    'runner_log_clean': "The runner's log has no error line; what the stand-in served",
    'run_scan_no_secret': 'No secret value, the made-up token included, in `compose config`, `docker inspect` or a log',
    'git_stand_in_removed': 'The stand-in git host is removed (before `down`)',
    # --with-dast
    'dast_target': 'A small web application (test equipment) serves on the `runner` network as the DAST target',
    'dast_profile_up': '`--profile dast up -d --wait`, with the target\'s one address allowed (timed)',
    'dast_runner_online': 'The DAST runner is registered and online (tag `dast`, no untagged jobs, announces ZAP); '
                          'ZAP is added to the scanners',
    'dast_host_and_definition': "The target's host on the Product's host list, an Environment and a passive ZAP "
                                'definition, through the interface routes',
    'scan_zap': 'Run the ZAP definition from the DAST Run scan page: the scan ends succeeded on the `dast` runner',
    'dast_findings': 'ZAP findings are on the Environment',
    'dast_runner_log_clean': "The DAST runner's log has no error line; what the target served",
    'dast_no_secret': 'No secret value, the DAST runner token included, in `compose config`, `docker inspect` or a log',
    'dast_equipment_removed': "The target and the profile's containers are removed (before `down`)",
    # --with-threat-intel
    'intel_watch': 'A watcher of connections to other hosts (test equipment) listens before the first start',
    'intel_question': 'The first administrator sees the threat intelligence question on the Projects page',
    'intel_no_request_before': 'Before the answer: web and scheduler opened no connection to another host; nothing was '
                               'downloaded',
    'intel_turn_on': '"Turn on and download now", posted through the form, is stored and turns both switches on',
    'intel_epss_kev': 'EPSS and KEV are loaded (timed from the answer)',
    'intel_advisories': 'The advisories are loaded (timed from the answer)',
    'intel_pages': '/ready and the Projects page answered all through the download',
    'intel_footprint': 'Web memory, /tmp, database growth and web workers during the download',
    'intel_after': 'After the download: the card is gone, a finding shows its EPSS score, web talked to the three hosts '
                   'only',
    'intel_watch_removed': 'The watcher is removed (before `down`)',
}

# --------------------------------------------------------------------------------------------------------------------
# Run scan (--with-run-scan): the stand-in git host and what the scans must show
# --------------------------------------------------------------------------------------------------------------------

#: Test equipment, not part of the product: copied into a container of the runner image and removed before `down`.
STAND_IN_PROGRAM = ROOT / 'scripts' / 'compose_acceptance_git_stand_in.py'
#: Where the program is copied in the container (by `docker cp` of a tar, so no host directory is bound).
STAND_IN_PATH = 'opt/git-stand-in/server.py'
#: The same names as the program's own (a test holds them equal).
STAND_IN_HOST = 'git.acceptance.test'
STAND_IN_PORT = 8443
STAND_IN_REPOSITORY = 'acceptance/sample-service'
STAND_IN_BRANCH = 'main'
STAND_IN_READY = 'STAND-IN-READY '
STAND_IN_REQUEST = 'REQUEST '
STAND_IN_TOKEN_ENV = 'STAND_IN_TOKEN_SHA256'
#: The label of the stand-in container: `docker ps -a --filter label=...=<project>` finds what this run started.
STAND_IN_LABEL = 'acceptance.git-stand-in'
#: The scanner user of the runner image, which the stand-in runs as as well.
STAND_IN_USER = '65532:65532'
#: The name of the connection and of the Environment the run creates.
CONNECTION_NAME = 'acceptance-git-stand-in'
SCAN_ENVIRONMENT = 'run-scan'
#: The scanners `runner.box.yml` switches on, in the order the run starts them: the two that keep no database first,
#: so they run while the runner is still downloading Trivy's.
RUN_SCAN_SCANNERS = ('Semgrep', 'Gitleaks', 'Trivy')
#: MANUAL_SCAN_SCANNERS as `runner-init` writes it (runner.box.yml `--enable-scans`, in that order; a test holds them equal).
BOX_SCANNER_LIST = ('Trivy', 'Semgrep', 'Gitleaks')
#: The scanners that wait for the runner's scanner data before it announces them (`datacache.SCANNER_COMPONENTS`).
DATA_SCANNERS = ('Trivy',)
#: Scanner -> the `n_scan_tool` row its findings' tests carry: the scanner catalog's name for the import type the scan
#: sends (`manual_scan_service.IMPORT_SCAN_TYPE_BY_SCANNER`, then `scanner_catalog_service.DEFAULT_SCANNERS`, where
#: `Semgrep SARIF` is an alias of `Semgrep`; a test holds them equal).
SCAN_TOOL_NAMES = {'Trivy': 'Trivy Scan', 'Semgrep': 'Semgrep', 'Gitleaks': 'Gitleaks Scan'}
#: What the runner keeps in its data directory, one generation each (`datacache.COMPONENTS`; a test holds them equal).
DATA_COMPONENTS = ('osv', 'trivy-db', 'trivy-java-db', 'grype')
#: Which components a scanner reads (`datacache.SCANNER_COMPONENTS`; a test holds them equal).
SCANNER_COMPONENTS = {'Trivy': ('trivy-db', 'trivy-java-db'), 'Trivy Image': ('trivy-db', 'trivy-java-db'),
                      'OSV-Scanner': ('osv',), 'Grype': ('grype',)}
RUNNER_DATA_DIR = '/var/lib/scan-runner/data'
RUNNER_SERVICE = 'runner'
#: The name runner.box.yml gives the runner (RUNNER_NAME's default).
RUNNER_NAME = 'compose-runner'
#: Where the wait for a scan stops: the end states of a scan (`ManualScanJob.TERMINAL_STATUSES`) and `failed`, an
#: attempt the product would try again. An acceptance run does not wait for the retry: a failed attempt fails the step.
JOB_TERMINAL = ('succeeded', 'partial_success', 'failed', 'timed_out', 'cancelled', 'dead_letter')
#: A runner log line that is an error: the agent's own `<time> ERROR <logger>: ...` format, or a Python traceback.
RUNNER_LOG_ERROR = re.compile(r'^\S+ (ERROR|CRITICAL) |Traceback \(most recent call last\)')
RUNNER_LOG_WARNING = re.compile(r'^\S+ WARNING ')
RUNNER_REFRESHED = re.compile(r'\b([a-z][a-z-]*): refreshed in (\d+) seconds')
RUNNER_REFRESH_FAILED = re.compile(r'\b([a-z][a-z-]*): the refresh failed')
#: Values a database backup holds after `--with-run-scan`, by name, and why (see DUMP_MAY_HOLD).
RUN_SCAN_DUMP_MAY_HOLD = {
    'connection-credential': "Integrations › Connections keeps a connection's credential in the dashboard's own "
                             'database in clear (table `system_setting`, key `INTEGRATION_CONNECTION_<id>_SECRET`)',
}
# --------------------------------------------------------------------------------------------------------------------
# Threat intelligence (--with-threat-intel): the watcher, the sampler and what the download must show
# --------------------------------------------------------------------------------------------------------------------

#: Test equipment, not part of the product: copied into a container of the application image and removed before `down`.
WATCH_PROGRAM = ROOT / 'scripts' / 'compose_acceptance_egress_watch.py'
WATCH_PATH = 'opt/egress-watch/watch.py'
#: The same names as the program's own (a test holds them equal).
WATCH_READY = 'WATCH-READY '
WATCH_EVENT = 'WATCH '
WATCH_STATS = 'WATCH-STATS '
WATCH_LABEL = 'acceptance.egress-watch'
#: Where the three downloads of the question come from with the default settings (a test holds them equal to the
#: registry's defaults).
THREAT_HOSTS = ('epss.empiricalsecurity.com', 'www.cisa.gov', 'osv-vulnerabilities.storage.googleapis.com')
#: The services whose silence the question promises.
APP_SERVICES = ('web', 'scheduler')
#: The chain steps (`job_run` names) and the ingest log's sources (`intel_onboarding_service`; a test holds them equal).
INTEL_EPSS_KEV_STEP = 'vuln_intel_fetch'
INTEL_ADVISORY_STEP = 'advisory_intel_fetch'
INTEL_DECISION_KEY = 'THREAT_INTEL_DOWNLOADS_DECISION'
INTEL_SWITCHES = ('VULN_INTEL_AUTO_FETCH_ENABLED', 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED')
#: A job run that has ended (`job_health_service`): anything but `running`.
INTEL_RUNNING = 'running'
INTEL_OK = ('success', 'idle')
INTEL_STOP_FILE = '/tmp/.acceptance-sampler-stop'
#: Runs inside the web container: the cgroup's memory and the bytes used of /tmp (which counts a deleted, still open
#: temporary file, as the advisory download's is) twice a second, until the stop file appears. Shell built-ins and
#: coreutils only, so it adds next to nothing to what it measures. `$1` bounds the number of samples.
INTEL_SAMPLER = (
    'rm -f ' + INTEL_STOP_FILE + '; i=0; '
    'while [ ! -e ' + INTEL_STOP_FILE + ' ] && [ "$i" -lt "$1" ]; do '
    'read current < /sys/fs/cgroup/memory.current; anon=0; shmem=0; file=0; '
    'while read key value; do case "$key" in anon) anon=$value;; shmem) shmem=$value;; file) file=$value;; esac; '
    'done < /sys/fs/cgroup/memory.stat; '
    'used=$(df -B1 --output=used /tmp | tail -n 1); '
    'echo SAMPLE "$(date +%s)" "$current" "$anon" "$shmem" "$file" $used; '
    'i=$((i+1)); sleep 0.5; done; '
    'read peak < /sys/fs/cgroup/memory.peak; echo PEAK "$peak"'
)
#: Runs inside the web container: the gunicorn processes (pid, parent, peak and present resident size) and the
#: cgroup's peak and kill counts, as one line of JSON.
INTEL_WORKERS_PROBE = """
import json, os
processes = []
for pid in os.listdir('/proc'):
    if not pid.isdigit():
        continue
    try:
        argv = open('/proc/%s/cmdline' % pid, 'rb').read().split(bytes(1))
        status = dict(line.split(':', 1) for line in open('/proc/%s/status' % pid).read().splitlines() if ':' in line)
    except OSError:
        continue
    if any(a.endswith(b'gunicorn') or a.startswith(b'gunicorn:') for a in argv) and 'VmHWM' in status:
        processes.append({'pid': int(pid), 'ppid': int(status['PPid']), 'hwm': int(status['VmHWM'].split()[0]) * 1024,
                          'rss': int(status['VmRSS'].split()[0]) * 1024})
events = dict(line.split() for line in open('/sys/fs/cgroup/memory.events').read().splitlines())
print(json.dumps({'processes': processes, 'peak': int(open('/sys/fs/cgroup/memory.peak').read()),
                  'oom_kill': int(events.get('oom_kill', 0))}))
"""

# --------------------------------------------------------------------------------------------------------------------
# DAST (--with-dast): the profile, the target and what the scan must show
# --------------------------------------------------------------------------------------------------------------------

#: Test equipment, not part of the product: copied into a container of the runner image and removed before `down`.
DAST_TARGET_PROGRAM = ROOT / 'scripts' / 'compose_acceptance_dast_target.py'
DAST_TARGET_PATH = 'opt/dast-target/server.py'
#: The same names as the program's own (a test holds them equal).
DAST_TARGET_HOST = 'shop.dast-acceptance.test'
DAST_TARGET_PORT = 8080
DAST_TARGET_READY = 'TARGET-READY '
DAST_TARGET_REQUEST = 'REQUEST '
DAST_TARGET_LABEL = 'acceptance.dast-target'
DAST_PROFILE = 'dast'
#: The services the profile adds (runner.compose.yml and runner.box.yml), and the one that keeps running.
DAST_PROFILE_SERVICES = ('runner-dast-token-dir', 'runner-tools', 'runner-dast-home', 'runner-dast-init', 'runner-dast')
DAST_RUNNER_SERVICE = 'runner-dast'
#: The name runner.compose.yml gives the DAST runner (RUNNER_DAST_NAME's default).
DAST_RUNNER_NAME = 'compose-dast-runner'
#: The runner's own switch for private targets (runner.compose.yml), set only for the `--profile dast up` command.
DAST_CIDRS_VARIABLE = 'RUNNER_DAST_ALLOWED_TARGET_CIDRS'
DAST_ENVIRONMENT = 'dast'
DAST_DEFINITION = 'acceptance-baseline'
#: The `n_scan_tool` row of ZAP's findings (the import type `ZAP Scan`).
DAST_TOOL_NAME = 'ZAP Scan'
#: ZAP's own line when its release is old (seen on the 2.16.1 image, RUNNER-01 evidence of 2026-12-20).
ZAP_OLD_RELEASE = re.compile(r'over a year old', re.IGNORECASE)
DAST_TOKEN_PATH = '/run/runner-secrets/token'
#: Only these characters go into a SQL literal the script writes (names it made itself); anything else is refused.
SQL_SAFE = re.compile(r'^[A-Za-z0-9 _.:/-]{1,200}$')
_MEM_UNITS = {'b': 1, 'kib': 1024, 'mib': 1024 ** 2, 'gib': 1024 ** 3, 'tib': 1024 ** 4,
              'kb': 1000, 'mb': 1000 ** 2, 'gb': 1000 ** 3, 'tb': 1000 ** 4}


# --------------------------------------------------------------------------------------------------------------------
# Secrets: never printed, never written
# --------------------------------------------------------------------------------------------------------------------

class SecretStore:
    """The secret values this run knows. They live in memory only; `scrub` removes them from any text before it is
    shown or written, `count_in` says how many of them a text holds (a number, never the values)."""

    def __init__(self):
        self._values = set()

    def add(self, value):
        if isinstance(value, bytes):
            value = value.decode('utf-8', 'replace')
        value = (value or '').strip()
        if len(value) >= MIN_SECRET_LENGTH:
            self._values.add(value)

    def __len__(self):
        return len(self._values)

    def scrub(self, text):
        if not text:
            return text
        for value in sorted(self._values, key=len, reverse=True):
            text = text.replace(value, REDACTED)
        # Every generated value is 64 hexadecimal characters; one this run has not read yet is hidden too.
        return HEX64.sub(REDACTED, text)

    def count_in(self, text):
        if not text:
            return 0
        if isinstance(text, bytes):
            text = text.decode('utf-8', 'replace')
        return sum(1 for value in self._values if value in text)


def read_secret_tar(data):
    """{name: bytes} for the regular files under `raw/` of the tar `init export-secrets` writes."""
    found = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        for member in archive.getmembers():
            if not member.isfile() or not member.name.startswith('raw/'):
                continue
            name = member.name[len('raw/'):]
            if not name or '/' in name or '..' in name:
                continue
            handle = archive.extractfile(member)
            if handle is not None:
                found[name] = handle.read()
    return found


def digests_of(raw):
    return {name: hashlib.sha256(value).hexdigest() for name, value in raw.items()}


# --------------------------------------------------------------------------------------------------------------------
# Running commands: the only place that touches `subprocess`
# --------------------------------------------------------------------------------------------------------------------

@dataclasses.dataclass
class CommandResult:
    args: list
    returncode: int
    stdout: object = ''           # str, or bytes when the command was run with binary=True
    stderr: str = ''
    seconds: float = 0.0
    timed_out: bool = False
    secret_output: bool = False   # the output may hold a secret: never shown, not even scrubbed


class _Background:
    """A command started and polled by the caller (`up --wait`, while /ready is polled meanwhile)."""

    def __init__(self, process, outfile, args, started):
        self._process, self._outfile, self.args, self._started = process, outfile, args, started

    def poll(self):
        return self._process.poll()

    def result(self, timeout=None):
        try:
            self._process.wait(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()
            timed_out = True
        self._outfile.seek(0)
        text = self._outfile.read().decode('utf-8', 'replace')
        self._outfile.close()
        return CommandResult(self.args, 124 if timed_out else self._process.returncode, text, '',
                             time.monotonic() - self._started, timed_out)


class SubprocessRunner:
    """Every external command of the script goes through here, as an argument list. `shell` is never used."""

    def run(self, args, *, input_bytes=None, stdin_path=None, timeout=600, env=None, cwd=None, binary=False,
            secret_output=False):
        args = [str(a) for a in args]
        started = time.monotonic()
        stdin = None
        try:
            if stdin_path is not None:
                stdin = open(stdin_path, 'rb')
            done = subprocess.run(args, input=input_bytes if stdin is None else None, stdin=stdin,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, env=env, cwd=cwd,
                                  check=False)
            stdout = done.stdout if binary else done.stdout.decode('utf-8', 'replace')
            return CommandResult(args, done.returncode, stdout, done.stderr.decode('utf-8', 'replace'),
                                 time.monotonic() - started, False, secret_output)
        except subprocess.TimeoutExpired as exc:
            return CommandResult(args, 124, b'' if binary else '', f'timed out after {timeout} s',
                                 time.monotonic() - started, True, secret_output)
        except OSError as exc:
            return CommandResult(args, 127, b'' if binary else '', f'could not start: {type(exc).__name__}',
                                 time.monotonic() - started, False, secret_output)
        finally:
            if stdin is not None:
                stdin.close()

    def start(self, args, *, env=None, cwd=None):
        args = [str(a) for a in args]
        outfile = tempfile.TemporaryFile()
        started = time.monotonic()
        try:
            process = subprocess.Popen(args, stdout=outfile, stderr=subprocess.STDOUT, env=env, cwd=cwd)
        except OSError as exc:
            outfile.close()
            return _Finished(CommandResult(args, 127, '', f'could not start: {type(exc).__name__}'))
        return _Background(process, outfile, args, started)


class _Finished:
    def __init__(self, result):
        self._result = result

    def poll(self):
        return self._result.returncode

    def result(self, timeout=None):
        return self._result


class HttpClient:
    """Plain HTTP for the readiness poll and the import upload. No proxy: the installation is on this machine."""

    def __init__(self):
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, method, url, *, data=None, headers=None, timeout=10):
        """(status or None, headers dict, body bytes). A refused connection is (None, {}, b'')."""
        request = urllib.request.Request(url, data=data, method=method, headers=headers or {})
        try:
            with self._opener.open(request, timeout=timeout) as response:
                return response.status, dict(response.headers), response.read()
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read()
            except Exception:
                body = b''
            return exc.code, dict(exc.headers or {}), body
        except (urllib.error.URLError, OSError, ValueError):
            return None, {}, b''


# --------------------------------------------------------------------------------------------------------------------
# Compose: one object per project name; every call carries `-p <project>`
# --------------------------------------------------------------------------------------------------------------------

def validate_project_name(name):
    if not isinstance(name, str) or not PROJECT_NAME.match(name):
        raise ValueError('a project name is lower-case letters, digits, "-" and "_", starting with a letter or digit '
                         '(Compose rules)')
    return name


class Compose:
    def __init__(self, project, files):
        self.project = validate_project_name(project)
        self.files = [str(f) for f in files]

    def args(self, *more, profiles=False):
        """The argument list of `docker compose -p <project> -f ... [--profile <name or *>] <more>`: `profiles` True is
        every profile, a string is that one."""
        args = ['docker', 'compose', '-p', self.project]
        for path in self.files:
            args += ['-f', path]
        if profiles:
            args += ['--profile', '*' if profiles is True else str(profiles)]
        return args + [str(m) for m in more]


class StepSkip(Exception):
    pass


class CommandFailed(Exception):
    def __init__(self, result):
        super().__init__('command failed')
        self.result = result


@dataclasses.dataclass
class StepResult:
    name: str
    title: str
    status: Optional[str] = None      # 'pass', 'fail' or 'skip'
    seconds: float = 0.0
    notes: list = dataclasses.field(default_factory=list)

    def note(self, text):
        self.notes.append(text)

    def fail(self, text):
        self.status = 'fail'
        self.notes.append(f'FAILED: {text}')

    def check(self, condition, ok, bad):
        if condition:
            self.notes.append(ok)
        else:
            self.fail(bad)
        return bool(condition)


# --------------------------------------------------------------------------------------------------------------------
# Parsing helpers (no Docker needed: the static test reads them)
# --------------------------------------------------------------------------------------------------------------------

_RFC3339 = re.compile(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z')


def parse_rfc3339(text):
    """A Docker timestamp (`2026-12-20T10:11:12.123456789Z`) as an aware datetime, or None."""
    match = _RFC3339.match((text or '').strip())
    if not match:
        return None
    base = datetime.datetime.strptime(match.group(1), '%Y-%m-%dT%H:%M:%S').replace(tzinfo=datetime.timezone.utc)
    micro = int((match.group(2) or '0')[:6].ljust(6, '0'))
    return base.replace(microsecond=micro)


def migration_window_seconds(log_text):
    """Seconds from the first "Checking for pending database migrations" line to the last "[MIGRATE]" line of a
    `docker compose logs --timestamps` text, or None when the logs do not say."""
    first = last = None
    for line in (log_text or '').splitlines():
        stamp = parse_rfc3339(line)
        if stamp is None:
            continue
        if first is None and 'Checking for pending database migrations' in line:
            first = stamp
        if '[MIGRATE]' in line:
            last = stamp
    if first is None or last is None or last < first:
        return None
    return (last - first).total_seconds()


def log_findings(log_text):
    """{label: number of lines} for the patterns in LOG_FAILURE_PATTERNS, plus 'migrations failed'."""
    counts = {label: 0 for label, _ in LOG_FAILURE_PATTERNS}
    counts['migrations failed'] = 0
    for line in (log_text or '').splitlines():
        for label, pattern in LOG_FAILURE_PATTERNS:
            if pattern.search(line):
                counts[label] += 1
        if MIGRATION_FAILED.search(line):
            counts['migrations failed'] += 1
    return counts


def published_ports(inspected):
    """[(service, host ip, host port, container port)] for every published port in `docker inspect` output."""
    found = []
    for container in inspected or []:
        service = ((container.get('Config') or {}).get('Labels') or {}).get(COMPOSE_SERVICE_LABEL, '?')
        ports = (container.get('NetworkSettings') or {}).get('Ports') or {}
        for container_port, bindings in sorted(ports.items()):
            for binding in bindings or []:
                found.append((service, binding.get('HostIp', ''), str(binding.get('HostPort', '')), container_port))
    return found


def parse_json_lines(text):
    rows = []
    for line in (text or '').splitlines():
        line = line.strip()
        if not line.startswith('{'):
            continue
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


def parse_rows(text):
    """psql -A -t -F '|' output as a list of lists."""
    return [line.split('|') for line in (text or '').splitlines() if line.strip()]


def tail_lines(text, count=12, width=300):
    lines = [line.rstrip()[:width] for line in (text or '').splitlines() if line.strip()]
    return lines[-count:]


class _FormParser(html.parser.HTMLParser):
    """The forms of a page: id, action, method and the named `input` fields (checkboxes and buttons are left out)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.loose_inputs = []
        self._open = None
        self._in_title = False
        self.title = ''

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form':
            self._open = {'id': attrs.get('id', ''), 'action': attrs.get('action', ''),
                          'method': (attrs.get('method') or 'get').lower(), 'fields': []}
            self.forms.append(self._open)
        elif tag == 'input' and attrs.get('name'):
            kind = (attrs.get('type') or 'text').lower()
            if kind in ('submit', 'button', 'checkbox', 'radio', 'image', 'file', 'reset'):
                return
            entry = (attrs['name'], attrs.get('value') or '')
            (self._open['fields'] if self._open is not None else self.loose_inputs).append(entry)
        elif tag == 'title':
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == 'form':
            self._open = None
        elif tag == 'title':
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def parse_forms(page_html):
    parser = _FormParser()
    try:
        parser.feed(page_html or '')
    except Exception:
        pass
    return parser


def find_csrf_token(page_html):
    parser = parse_forms(page_html)
    for form in parser.forms:
        for name, value in form['fields']:
            if name == 'csrf_token' and value:
                return value
    for name, value in parser.loose_inputs:
        if name == 'csrf_token' and value:
            return value
    return None


def form_with_field(page_html, field):
    for form in parse_forms(page_html).forms:
        if any(name == field for name, _ in form['fields']):
            return form
    return None


def issued_token_from(page_html):
    """The raw token the "API token created" page shows once (`<code ...>TOKEN</code>` after `data-token-issued`)."""
    match = re.search(r'data-token-issued.*?<code[^>]*>\s*([^<\s]+)\s*</code>', page_html or '', re.DOTALL)
    return match.group(1) if match else None


def product_id_in(page_html, name):
    """The id of the Product called `name` in the Create Project form's Product select (an `<option value="N">` whose
    text is the name). None when the page has no such option: the layout is an assumption, never measured."""
    pattern = r'<option[^>]*\bvalue="(\d+)"[^>]*>\s*' + re.escape(name) + r'\s*</option>'
    match = re.search(pattern, page_html or '')
    if match:
        return match.group(1)
    pattern = r'\bvalue="(\d+)"[^>]*\bdata-name="' + re.escape(html.escape(name)) + r'"'
    match = re.search(pattern, page_html or '')
    return match.group(1) if match else None


def multipart_body(fields, files):
    """(content type, body bytes) of a multipart/form-data upload. `files` is [(field, filename, bytes, type)]."""
    boundary = uuid.uuid4().hex
    out = io.BytesIO()
    for name, value in fields:
        out.write(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    for name, filename, content, kind in files:
        out.write((f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
                   f'Content-Type: {kind}\r\n\r\n').encode())
        out.write(content)
        out.write(b'\r\n')
    out.write(f'--{boundary}--\r\n'.encode())
    return f'multipart/form-data; boundary={boundary}', out.getvalue()


def fixture_finding_count(path=FIXTURE):
    report = json.loads(Path(path).read_text(encoding='utf-8'))
    return sum(len(result.get('Vulnerabilities') or []) for result in report.get('Results') or [])


# Run scan helpers (no Docker needed either) -------------------------------------------------------------------------

def sql_literal(text):
    """`text` quoted as a SQL string literal, for the names this run made itself. Anything outside SQL_SAFE is refused
    rather than escaped: the script never puts a value it did not choose into SQL."""
    if not isinstance(text, str) or not SQL_SAFE.match(text):
        raise ValueError('refusing to put this value into SQL')
    return "'" + text + "'"


def stand_in_archive(program=STAND_IN_PROGRAM, path=STAND_IN_PATH):
    """The tar `docker cp -` reads: a test equipment program at `path`, owned by root, readable by everyone."""
    data = Path(program).read_bytes()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w') as archive:
        parts = path.split('/')
        for depth in range(1, len(parts)):
            directory = tarfile.TarInfo('/'.join(parts[:depth]))
            directory.type, directory.mode = tarfile.DIRTYPE, 0o755
            archive.addfile(directory)
        info = tarfile.TarInfo(path)
        info.size, info.mode = len(data), 0o644
        archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def parse_stand_in_ready(log_text):
    """The stand-in's `STAND-IN-READY {json}` line as a dict, or None while it has not written one."""
    for line in (log_text or '').splitlines():
        if line.startswith(STAND_IN_READY):
            try:
                data = json.loads(line[len(STAND_IN_READY):])
            except ValueError:
                return None
            return data if isinstance(data, dict) and data.get('commit') and data.get('ca_pem') else None
    return None


def stand_in_requests(log_text):
    """{(method, kind, status, auth): count} of the stand-in's `REQUEST` lines."""
    counts = {}
    for line in (log_text or '').splitlines():
        if not line.startswith(STAND_IN_REQUEST):
            continue
        fields = line[len(STAND_IN_REQUEST):].split()
        if len(fields) != 4:
            continue
        key = (fields[0], fields[1], fields[2], fields[3])
        counts[key] = counts.get(key, 0) + 1
    return counts


def parse_target_ready(log_text):
    """The DAST target's `TARGET-READY {json}` line as a dict, or None while it has not written one."""
    for line in (log_text or '').splitlines():
        if line.startswith(DAST_TARGET_READY):
            try:
                data = json.loads(line[len(DAST_TARGET_READY):])
            except ValueError:
                return None
            return data if isinstance(data, dict) and data.get('host') and data.get('paths') else None
    return None


def target_requests(log_text):
    """{(method, path, status): count} of the DAST target's `REQUEST` lines."""
    counts = {}
    for line in (log_text or '').splitlines():
        if not line.startswith(DAST_TARGET_REQUEST):
            continue
        fields = line[len(DAST_TARGET_REQUEST):].split()
        if len(fields) != 3:
            continue
        key = (fields[0], fields[1], fields[2])
        counts[key] = counts.get(key, 0) + 1
    return counts


def container_address(networks_json, network):
    """The container's IPv4 address on `network`, from `docker inspect --format '{{json .NetworkSettings.Networks}}'`;
    None when it has none there."""
    try:
        networks = json.loads(networks_json or '{}')
    except ValueError:
        return None
    entry = networks.get(network) if isinstance(networks, dict) else None
    address = (entry or {}).get('IPAddress') if isinstance(entry, dict) else None
    return address or None


def watch_archive(program=WATCH_PROGRAM, path=WATCH_PATH):
    return stand_in_archive(program, path)


def parse_watch_log(log_text):
    """(ready, events, statistics) from the watcher's log: the `WATCH-READY` object or None, every `WATCH` object in
    order, and the last `WATCH-STATS` object or None."""
    ready, events, stats = None, [], None
    for line in (log_text or '').splitlines():
        for marker in (WATCH_READY, WATCH_STATS, WATCH_EVENT):
            if not line.startswith(marker):
                continue
            try:
                value = json.loads(line[len(marker):])
            except ValueError:
                break
            if marker == WATCH_READY:
                ready = value
            elif marker == WATCH_STATS:
                stats = value
            else:
                events.append(value)
            break
    return ready, events, stats


def describe_events(events, services):
    """`{service: {what: count}}`: what each container asked for, by name where a name was seen. `services` maps a
    container's address to its service; an address of a container that has ended stays an address."""
    named = {(e['src'], e['dst']) for e in events if e['kind'] == 'tls'}
    found = {}
    for event in events:
        if event['kind'] in ('tls', 'dns'):
            what = f"{event['kind']} {event['name']}"
        elif event['kind'] == 'tcp' and (event['src'], event['dst']) in named:
            continue                                    # the SYN of a connection the TLS line names
        else:
            what = f"{event['kind']} {event['dst']}:{event['port']}"
        per = found.setdefault(services.get(event['src'], event['src']), {})
        per[what] = per.get(what, 0) + 1
    return found


def other_hosts(events, services, among=APP_SERVICES, allowed=()):
    """What the containers of `among` sent to other hosts that is not a name in `allowed` (or a connection to an address
    such a name was asked of): sorted `service: what` lines."""
    mine = [e for e in events if services.get(e['src']) in among]
    good = {(e['src'], e['dst']) for e in mine if e['kind'] == 'tls' and e['name'] in allowed}
    bad = set()
    for event in mine:
        service = services[event['src']]
        if event['kind'] in ('tls', 'dns'):
            if event['name'] not in allowed:
                bad.add(f"{service}: {event['kind']} {event['name']}")
        elif (event['src'], event['dst']) not in good:
            bad.add(f"{service}: {event['kind']} {event['dst']}:{event['port']}")
    return sorted(bad)


def parse_samples(text):
    """The sampler's output as the highest value of each column, when anonymous memory was highest, the first and the
    last sample, the number of samples and the kernel's own peak."""
    found = {'samples': 0, 'current': 0, 'anon': 0, 'shmem': 0, 'file': 0, 'tmp': 0, 'kernel_peak': 0, 'anon_at': 0}
    first, last = {}, {}
    for line in (text or '').splitlines():
        parts = line.split()
        if len(parts) == 7 and parts[0] == 'SAMPLE' and all(p.isdigit() for p in parts[1:]):
            values = dict(zip(('current', 'anon', 'shmem', 'file', 'tmp'), map(int, parts[2:])))
            first, last = first or values, values
            if values['anon'] > found['anon']:
                found['anon_at'] = int(parts[1])
            found['samples'] += 1
            for key, value in values.items():
                found[key] = max(found[key], value)
        elif len(parts) == 2 and parts[0] == 'PEAK' and parts[1].isdigit():
            found['kernel_peak'] = int(parts[1])
    found['first'], found['last'] = first, last
    return found


def intel_card(page_html):
    """(mode, hosts, statuses) of the threat intelligence card on a page; ('', [], {}) when there is none."""
    mode = re.search(r'data-intel-question="(ask|status)"', page_html or '')
    hosts = [h.strip() for h in re.findall(r'data-intel-host>([^<]*)<', page_html or '')]
    statuses = dict(re.findall(r'data-intel-source="(\w+)"\s+data-intel-source-status="(\w+)"', page_html or ''))
    return (mode.group(1) if mode else ''), hosts, statuses


class _CheckedParser(html.parser.HTMLParser):
    def __init__(self, name):
        super().__init__(convert_charrefs=True)
        self.name, self.values = name, []

    def handle_starttag(self, tag, attrs):
        if tag != 'input':
            return
        names = dict(attrs)
        if names.get('name') == self.name and (names.get('type') or '').lower() in ('checkbox', 'radio') \
                and 'checked' in names:
            self.values.append(names.get('value') or '')


def checked_values(page_html, name):
    """The values of the ticked checkboxes (and the chosen radio button) called `name`, as a browser would post them."""
    parser = _CheckedParser(name)
    try:
        parser.feed(page_html or '')
    except Exception:
        pass
    return parser.values


def page_messages(page_html, limit=3):
    """The text of the page's alerts (the flashed messages and a form's problems), tags removed, at most `limit`."""
    found = []
    for match in re.finditer(r'<(div|li)[^>]*class="[^"]*\b(alert|invalid-feedback)\b[^"]*"[^>]*>(.*?)</\1>',
                             page_html or '', re.DOTALL):
        text = ' '.join(html.unescape(re.sub(r'<[^>]+>', ' ', match.group(3))).split())
        if text:
            found.append(text[:240])
        if len(found) >= limit:
            break
    return found


def job_id_from_location(location):
    """The scan id of the page Run scan redirects to after it queued one (`/scans/<id>`), else None."""
    match = re.search(r'/(?:manual-)?scans/(\d+)/?$', urllib.parse.urlsplit(location or '').path)
    return int(match.group(1)) if match else None


def parse_mem_bytes(text):
    """Bytes of a `docker stats` memory figure (`123.4MiB`, or the first half of `123.4MiB / 4GiB`); None if unreadable."""
    match = re.match(r'\s*([\d.]+)\s*([KMGT]?i?B)\b', (text or '').split('/')[0], re.IGNORECASE)
    if not match:
        return None
    unit = _MEM_UNITS.get(match.group(2).lower())
    return int(float(match.group(1)) * unit) if unit else None


def parse_du(text):
    """{path: bytes} of `du -s -B1` output."""
    sizes = {}
    for line in (text or '').splitlines():
        size, _, path = line.partition('\t')
        if size.strip().isdigit() and path.strip():
            sizes[path.strip()] = int(size)
    return sizes


def runner_log_summary(text):
    """What the runner's log says: its error and warning lines, and per data component the seconds of each refresh
    and the number of failed refreshes."""
    errors, warnings, refreshed, failed = [], [], {}, {}
    for line in (text or '').splitlines():
        if RUNNER_LOG_ERROR.search(line):
            errors.append(line)
        elif RUNNER_LOG_WARNING.search(line):
            warnings.append(line)
        match = RUNNER_REFRESHED.search(line)
        if match:
            refreshed.setdefault(match.group(1), []).append(int(match.group(2)))
        match = RUNNER_REFRESH_FAILED.search(line)
        if match:
            failed[match.group(1)] = failed.get(match.group(1), 0) + 1
    return {'errors': errors, 'warnings': warnings, 'refreshed': refreshed, 'failed': failed}


def human_bytes(value):
    if value is None:
        return '?'
    return f'{value / 1024 ** 3:.2f} GiB' if value >= 1024 ** 3 else f'{value / 1024 ** 2:.0f} MiB'


# --------------------------------------------------------------------------------------------------------------------
# A browser that follows redirects by hand (sign-in steps; never run so far)
# --------------------------------------------------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@contextlib.contextmanager
def localhost_names_resolve_to_loopback():
    """`localhost` and `*.localhost` (the sign-in address of the plan) resolve to 127.0.0.1 inside this block, so the
    run does not depend on the machine's resolver for them."""
    original = socket.getaddrinfo

    def patched(host, *args, **kwargs):
        if isinstance(host, str) and (host == 'localhost' or host.endswith('.localhost')):
            host = '127.0.0.1'
        return original(host, *args, **kwargs)

    socket.getaddrinfo = patched
    try:
        yield
    finally:
        socket.getaddrinfo = original


@dataclasses.dataclass
class Page:
    status: Optional[int]
    url: str
    headers: dict
    text: str

    @property
    def location(self):
        return self.headers.get('Location') or self.headers.get('location') or ''


def is_loopback_host(host):
    """`localhost`, a `*.localhost` name or a 127.x address: what a browser treats as a secure origin even over http."""
    host = (host or '').lower().rstrip('.')
    return host == 'localhost' or host.endswith('.localhost') or host.startswith('127.')


class LoopbackSecureCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """Send a `Secure` cookie over plain http to a loopback name, as browsers do (they count http://localhost and
    http://*.localhost as secure origins). Keycloak sets its sign-in cookies (AUTH_SESSION_ID, KC_RESTART, ...) with
    `Secure` even over http; the standard library's policy would keep them back and Keycloak then answers the sign-in
    form with 400 ("Cookie not found"). Every other host keeps the standard rule."""

    def return_ok_secure(self, cookie, request):
        if cookie.secure and is_loopback_host(urllib.parse.urlsplit(request.get_full_url()).hostname):
            return True
        return super().return_ok_secure(cookie, request)


class Browser:
    """Cookies, no automatic redirects: each hop is seen. The body of a page is never written anywhere."""

    def __init__(self):
        jar = http.cookiejar.CookieJar(policy=LoopbackSecureCookiePolicy())
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar), _NoRedirect())

    def _open(self, request, timeout=20):
        try:
            with self._opener.open(request, timeout=timeout) as response:
                return Page(response.status, request.full_url, dict(response.headers),
                            response.read().decode('utf-8', 'replace'))
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read().decode('utf-8', 'replace')
            except Exception:
                body = ''
            return Page(exc.code, request.full_url, dict(exc.headers or {}), body)
        except (urllib.error.URLError, OSError, ValueError):
            return Page(None, request.full_url, {}, '')

    def get(self, url):
        return self._open(urllib.request.Request(url, method='GET'))

    def post(self, url, fields):
        data = urllib.parse.urlencode(list(fields.items()) if isinstance(fields, dict) else list(fields)).encode()
        return self._open(urllib.request.Request(
            url, data=data, method='POST', headers={'Content-Type': 'application/x-www-form-urlencoded'}))

    def follow(self, page, limit=15):
        for _ in range(limit):
            if page.status not in (301, 302, 303, 307, 308) or not page.location:
                return page
            page = self.get(urllib.parse.urljoin(page.url, page.location))
        return page


# --------------------------------------------------------------------------------------------------------------------
# The run
# --------------------------------------------------------------------------------------------------------------------

def utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


class Context:
    """One acceptance run. Every step is a method named `step_<name>`; `PLAN` fixes their order."""

    #: (step name, needs sign-in)
    PLAN = (
        ('config', False), ('build', False), ('up', False), ('ready_health', False),
        ('secrets_not_exposed', False), ('role_not_superuser', False), ('ports', False), ('logs_clean', False),
        ('first_migration', False), ('second_up', False),
        ('sign_in_first_admin', True), ('keycloak_issuer', True), ('create_product_project_token', True),
        ('import_fixture', True),
        ('stats', False), ('down_up', False), ('sign_in_after_restart', True),
        ('backup_restore', False), ('sign_in_after_restore', True),
        ('logs_clean_final', False), ('removal', False),
    )
    #: `--with-run-scan`: after the fixture upload. Each needs the sign-in (the browser of the first administrator).
    RUN_SCAN_PLAN = (
        ('runner_online', True), ('git_stand_in', True), ('connection_and_environment', True),
        ('scan_semgrep', True), ('scan_gitleaks', True), ('scanner_data_ready', True), ('scan_trivy', True),
        ('scan_findings', True), ('runner_log_clean', True), ('run_scan_no_secret', True),
        ('git_stand_in_removed', True),
    )

    #: `--with-dast`: after the fixture upload, or with `--with-run-scan` right after `runner_online` (so the repository
    #: scans run while the DAST runner is online). DAST_END closes it: after the repository scans when both are given.
    DAST_PLAN = (
        ('dast_target', True), ('dast_profile_up', True), ('dast_runner_online', True),
        ('dast_host_and_definition', True), ('scan_zap', True), ('dast_findings', True),
        ('dast_runner_log_clean', True),
    )
    DAST_END = (('dast_no_secret', True), ('dast_equipment_removed', True))

    #: `--with-threat-intel`: the watcher is up before the first start; the rest after the fixture upload, so the
    #: download has findings to score. Removed before `down` (its bridges go with the installation).
    INTEL_WATCH = ('intel_watch', True)
    INTEL_PLAN = (
        ('intel_question', True), ('intel_no_request_before', True), ('intel_turn_on', True),
        ('intel_epss_kev', True), ('intel_advisories', True), ('intel_pages', True), ('intel_footprint', True),
        ('intel_after', True), ('intel_watch_removed', True),
    )

    def plan(self):
        """PLAN, with INTEL_PLAN when `--with-threat-intel` is given, RUN_SCAN_PLAN after the fixture upload when `--with-run-scan` is given and the DAST steps when
        `--with-dast` is (see DAST_PLAN)."""
        run_scan = getattr(self.args, 'with_run_scan', False)
        dast = getattr(self.args, 'with_dast', False)
        intel = getattr(self.args, 'with_threat_intel', False)
        if not run_scan and not dast and not intel:
            return self.PLAN
        steps = []
        for entry in self.PLAN:
            if intel and entry[0] == 'up':
                steps.append(self.INTEL_WATCH)
            steps.append(entry)
            if entry[0] != 'import_fixture':
                continue
            if intel:
                steps.extend(self.INTEL_PLAN)
            if not run_scan and not dast:
                continue
            if not run_scan:
                steps.extend(self.DAST_PLAN + self.DAST_END)
                continue
            for scan_entry in self.RUN_SCAN_PLAN:
                if dast and scan_entry[0] == 'git_stand_in_removed':
                    steps.extend(self.DAST_END)
                steps.append(scan_entry)
                if dast and scan_entry[0] == 'runner_online':
                    steps.extend(self.DAST_PLAN)
        return tuple(steps)

    def __init__(self, args, runner=None, http=None, sleep=time.sleep, clock=time.monotonic):
        self.args = args
        self.runner = runner or SubprocessRunner()
        self.http = http or HttpClient()
        self.sleep = sleep
        self.clock = clock
        self.store = SecretStore()
        self.results = []
        self.commands = []                  # (args as text, exit code, seconds): the appendix of the evidence
        self.facts = {}                     # versions, image, measurements for the evidence header
        self.owned = {}                     # project -> True when this run found it empty (so it may remove it)
        self.touched = set()                # projects this run has started something in
        self.removed = set()                # projects whose removal step already passed
        self.last_inspect_text = ''
        self.interrupted = False
        self.abort = None
        self.workdir = None
        self.stats_rows = []
        self.df_lines = []
        self.state = {}
        self.stand_in = None                # the stand-in git host's container name while it exists
        self.dast_target = None             # the DAST target's container name while it exists
        self.watcher = None                 # the egress watcher's container name while it exists
        self.sampler = None                 # the sampler running inside `web`
        self.started_at = utc_now()

        files = [COMPOSE_FILE] if args.image else [COMPOSE_FILE, BUILD_FILE]
        self.c1 = Compose(args.project, files)
        self.c2 = Compose(args.restore_project, files)
        self.keycloak_port = getattr(args, 'keycloak_port', None) or 8081
        self.keycloak_url = (getattr(args, 'keycloak_url', None)
                             or f'http://keycloak.localhost:{self.keycloak_port}').rstrip('/')
        self.env = self._environment()
        self.ready_url = f'http://127.0.0.1:{args.port}/ready'
        self.dashboard_url = f'http://localhost:{args.port}'

    # ---- plumbing ---------------------------------------------------------------------------------------------

    def _environment(self):
        # RUNNER_DAST_*: the DAST runner's guard is set by the run itself, for one command (step `dast_profile_up`).
        env = {k: v for k, v in os.environ.items() if not k.startswith(('COMPOSE_', 'INSTALL_', 'RUNNER_DAST_'))}
        env['INSTALL_DASHBOARD_PORT'] = str(self.args.port)
        env['INSTALL_KEYCLOAK_PORT'] = str(self.keycloak_port)
        if getattr(self.args, 'build_tag', None) and not self.args.image:
            env['INSTALL_DASHBOARD_IMAGE'] = self.args.build_tag
        if self.args.image:
            env['INSTALL_DASHBOARD_IMAGE'] = self.args.image
        if getattr(self.args, 'runner_image', None):
            env['INSTALL_RUNNER_IMAGE'] = self.args.runner_image
        if getattr(self.args, 'keycloak_image', None):
            env['INSTALL_KEYCLOAK_IMAGE'] = self.args.keycloak_image
        return env

    def _run(self, args, **kw):
        kw.setdefault('env', self.env)
        kw.setdefault('cwd', str(ROOT))
        result = self.runner.run(args, **kw)
        text = ' '.join(str(a) for a in result.args)
        if len(text) > 400:
            text = text[:400] + ' ...'
        self.commands.append((self.store.scrub(text), result.returncode, result.seconds))
        return result

    def docker(self, *more, **kw):
        return self._run(['docker'] + [str(m) for m in more], **kw)

    def dc(self, compose, *more, profiles=False, **kw):
        return self._run(compose.args(*more, profiles=profiles), **kw)

    def describe(self, result, what=None):
        """One line plus the last output lines of a failed command, scrubbed. Output that may hold a secret is left out."""
        head = f'{what or " ".join(result.args[:4])} exited {result.returncode}'
        if result.timed_out:
            head += ' (timed out)'
        if result.secret_output:
            return head + ' (output withheld)'
        text = (result.stderr or '') + '\n' + (result.stdout if isinstance(result.stdout, str) else '')
        tail = ' | '.join(tail_lines(text))
        return f'{head}: {tail}' if tail else head

    def need(self, fact, reason):
        if not self.facts.get(fact):
            raise StepSkip(f'skipped: {reason}')

    def ensure_workdir(self):
        if self.workdir is None:
            self.workdir = Path(tempfile.mkdtemp(prefix='compose-acceptance-'))
            os.chmod(self.workdir, 0o700)
        return self.workdir

    # ---- Docker helpers ---------------------------------------------------------------------------------------

    def project_resources(self, project):
        """{containers, volumes, networks}: the ids or names carrying the project's label."""
        label = f'label={COMPOSE_PROJECT_LABEL}={project}'
        found = {}
        for kind, command in (('containers', ['ps', '-a', '-q']), ('volumes', ['volume', 'ls', '-q']),
                              ('networks', ['network', 'ls', '-q'])):
            result = self.docker(*command, '--filter', label)
            if result.returncode != 0:
                raise CommandFailed(result)
            found[kind] = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        return found

    def container_ids(self, project, running_only=False):
        command = ['ps', '-q'] if running_only else ['ps', '-a', '-q']
        result = self.docker(*command, '--filter', f'label={COMPOSE_PROJECT_LABEL}={project}')
        if result.returncode != 0:
            raise CommandFailed(result)
        return [line.strip() for line in result.stdout.splitlines() if line.strip()]

    def inspect_project(self, project):
        ids = self.container_ids(project)
        if not ids:
            return []
        result = self.docker('inspect', *ids, secret_output=True)
        if result.returncode != 0:
            raise CommandFailed(result)
        self.last_inspect_text = result.stdout
        try:
            return json.loads(result.stdout)
        except ValueError:
            raise CommandFailed(CommandResult(result.args, 1, '', 'docker inspect output is not JSON'))

    def service_container(self, project, service):
        for container in self.inspect_project(project):
            labels = (container.get('Config') or {}).get('Labels') or {}
            if labels.get(COMPOSE_SERVICE_LABEL) == service:
                return container
        return None

    def load_secrets(self, compose):
        """The raw secret values of an installation, through `init export-secrets`. Remembered in the store."""
        result = self.dc(compose, 'run', '--rm', '-T', 'init', 'export-secrets', binary=True, secret_output=True,
                         timeout=300)
        if result.returncode != 0:
            raise CommandFailed(result)
        raw = read_secret_tar(result.stdout)
        if not raw:
            raise CommandFailed(CommandResult(result.args, 1, '', 'export-secrets returned no files under raw/',
                                              secret_output=True))
        for value in raw.values():
            self.store.add(value)
        if compose is self.c1:
            # By name, for the backup check: which raw value a dump may hold (DUMP_MAY_HOLD) and which it holds.
            self.state['raw_by_name'] = {name: value.decode('utf-8', 'replace').strip() for name, value in raw.items()}
        return raw, result.stdout

    def psql(self, compose, sql, db='postgres'):
        result = self.dc(compose, 'exec', '-T', 'postgres', 'psql', '-U', 'postgres', '-d', db, '-v',
                         'ON_ERROR_STOP=1', '-X', '-q', '-A', '-t', '-F', '|', '-c', sql)
        if result.returncode != 0:
            raise CommandFailed(result)
        return parse_rows(result.stdout)

    def snapshot(self, compose):
        """What must survive a restart and a restore: the marker, the migration count and the finding count."""
        return {
            'marker': self.psql(compose, 'SELECT v FROM acceptance_marker WHERE id = 1')[0][0],
            'migrations': int(self.psql(compose, 'SELECT count(*) FROM migration_history', db='dashboard')[0][0]),
            'findings': int(self.psql(compose, 'SELECT count(*) FROM n_finding', db='dashboard')[0][0]),
        }

    def http_ready(self):
        status, _, _ = self.http.request('GET', self.ready_url, timeout=3)
        return status

    def wait_ready(self, seconds=120):
        deadline = self.clock() + seconds
        while True:
            status = self.http_ready()
            if status == 200:
                return True
            if self.clock() >= deadline:
                return False
            self.sleep(2)

    def logs(self, compose, service, timestamps=True, profiles=False):
        args = ['logs', '--no-color', '--no-log-prefix']
        if timestamps:
            args.append('--timestamps')
        result = self.dc(compose, *args, service, profiles=profiles, timeout=300)
        if result.returncode != 0:
            raise CommandFailed(result)
        return result.stdout + '\n' + (result.stderr or '')

    # ---- the run ----------------------------------------------------------------------------------------------

    def run_step(self, name, func, needs_sign_in=False):
        result = StepResult(name, STEP_TITLES.get(name, name))
        self.results.append(result)
        if needs_sign_in and not self.args.with_sign_in:
            result.status = 'skip'
            result.note(SIGN_IN_UNTESTED)
            return result
        if self.abort and name not in ('versions', 'preflight'):
            result.status = 'skip'
            result.note(f'skipped: {self.abort}')
            return result
        started = self.clock()
        try:
            func(result)
        except StepSkip as exc:
            result.status = 'skip'
            result.note(str(exc))
        except CommandFailed as exc:
            result.fail(self.describe(exc.result))
        except KeyboardInterrupt:
            self.interrupted = True
            result.fail('interrupted')
            raise
        except Exception as exc:
            frame = traceback.extract_tb(exc.__traceback__)[-1] if exc.__traceback__ else None
            where = f' at {Path(frame.filename).name}:{frame.lineno}' if frame else ''
            result.fail(f'unexpected {type(exc).__name__}{where}: {exc}')
        result.seconds = self.clock() - started
        if result.status is None:
            result.status = 'pass'
        return result

    def run_all(self):
        self.run_step('versions', self.step_versions)
        self.run_step('preflight', self.step_preflight)
        if self.results[-1].status == 'fail':
            self.abort = 'the pre-flight refused to start (nothing was created)'
        for name, needs_sign_in in self.plan():
            self.run_step(name, getattr(self, f'step_{name}'), needs_sign_in)

    def ok(self):
        return bool(self.results) and not any(r.status == 'fail' for r in self.results)

    # ---- steps ------------------------------------------------------------------------------------------------

    def step_versions(self, rec):
        client = self.docker('version', '--format', '{{.Client.Version}}')
        server = self.docker('version', '--format', '{{.Server.Version}}')
        compose = self.docker('compose', 'version', '--short')
        info = self.docker('info', '--format', '{{.Architecture}}|{{.OperatingSystem}}|{{.NCPU}}|{{.MemTotal}}')
        for label, result in (('docker client', client), ('docker server', server), ('compose', compose),
                              ('docker info', info)):
            if result.returncode != 0:
                rec.fail(self.describe(result, label))
        self.facts['docker_client'] = client.stdout.strip() or '?'
        self.facts['docker_server'] = server.stdout.strip() or '?'
        self.facts['compose'] = compose.stdout.strip() or '?'
        parts = (info.stdout.strip().split('|') + ['?'] * 4)[:4]
        self.facts['engine_arch'], self.facts['os'], self.facts['cpus'], self.facts['mem_bytes'] = parts
        self.facts['machine'] = platform.machine()
        self.facts['python'] = platform.python_version()
        rec.note(f"Docker client {self.facts['docker_client']}, server {self.facts['docker_server']}, "
                 f"Compose {self.facts['compose']}")
        rec.note(f"architecture: machine {self.facts['machine']}, engine {self.facts['engine_arch']}; "
                 f"{self.facts['cpus']} CPUs; memory {self.facts['mem_bytes']} bytes")
        rec.note(f'HEAD given: {self.args.head}')
        head = self._run(['git', 'rev-parse', 'HEAD'])
        if head.returncode == 0 and head.stdout.strip():
            matches = head.stdout.strip() == self.args.head
            rec.check(matches, 'git rev-parse HEAD equals the given HEAD',
                      'git rev-parse HEAD differs from the given HEAD: the tree under test is not the one named')
            status = self._run(['git', 'status', '--porcelain'])
            if status.returncode == 0:
                changed = len([line for line in status.stdout.splitlines() if line.strip()])
                self.facts['tree'] = 'clean' if not changed else f'{changed} path(s) differ from HEAD'
                rec.note(f"working tree: {self.facts['tree']}")
        else:
            rec.note('git is not available here: the working tree could not be compared with HEAD')

    def step_preflight(self, rec):
        names = (self.args.project, self.args.restore_project)
        if not rec.check(names[0] != names[1], 'the two project names differ',
                         'the installation and the restore project must have different names'):
            return
        for project in names:
            found = self.project_resources(project)
            total = sum(len(v) for v in found.values())
            if total == 0:
                self.owned[project] = True
                rec.note(f'project {project}: empty, this run created everything it will find in it')
            elif self.args.reuse:
                self.owned[project] = False
                rec.note(f'project {project} already has {len(found["containers"])} container(s), '
                         f'{len(found["volumes"])} volume(s), {len(found["networks"])} network(s): --reuse given, '
                         f'so it is used as it is and nothing of it is removed by this run')
            else:
                rec.fail(f'project {project} already has {len(found["containers"])} container(s), '
                         f'{len(found["volumes"])} volume(s), {len(found["networks"])} network(s); refusing to '
                         f'start (pass --reuse to use it; nothing of it would be removed)')
        if self.owned.get(self.args.project):
            for port, option in ((self.args.port, '--port'), (self.keycloak_port, '--keycloak-port')):
                probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    probe.bind(('127.0.0.1', port))
                    rec.note(f'port 127.0.0.1:{port} is free')
                except OSError:
                    rec.fail(f'port 127.0.0.1:{port} is in use: stop what holds it or pass {option}')
                finally:
                    probe.close()
        if (ROOT / 'deploy' / 'compose' / '.env').exists():
            rec.note('warning: deploy/compose/.env exists and is read by Compose; its values are not in this evidence')
        rec.note(f'Compose project names, given with -p by this script (the test\'s own names): '
                 f'installation `{self.args.project}`, restore target `{self.args.restore_project}`')

    def step_config(self, rec):
        for label, profiles in (('config -q', False), ('--profile "*" config -q', True)):
            result = self.dc(self.c1, 'config', '-q', profiles=profiles, timeout=120)
            rec.check(result.returncode == 0, f'`{label}` exits 0', self.describe(result, label))
        if self.facts.get('compose') and self.facts['compose'] != '?':
            rec.note(f"Compose {self.facts['compose']} accepted the file")
        image = self.dc(self.c1, 'config', '--format', 'json', timeout=120)
        if image.returncode == 0:
            try:
                web_image = json.loads(image.stdout)['services']['web']['image']
                self.facts['image'] = web_image
                rec.note(f'application image named by the file: {web_image}')
            except (ValueError, KeyError, TypeError):
                rec.note('could not read the application image name from `config --format json`')

    def step_build(self, rec):
        if self.args.image:
            raise StepSkip(f'skipped: --image {self.args.image} given, the build file is not used')
        if self.args.skip_build:
            raise StepSkip('skipped: --skip-build given (the image must exist already)')
        result = self.dc(self.c1, 'build', timeout=self.args.build_timeout)
        rec.check(result.returncode == 0, f'build finished in {result.seconds:.0f} s',
                  self.describe(result, 'build'))
        rec.note(f'build time: {result.seconds:.1f} s (cold cache unless the image layers existed before)')
        self.facts['build_seconds'] = result.seconds

    def _report_states(self, rec, project):
        for container in sorted(self.inspect_project(project),
                                key=lambda c: ((c.get('Config') or {}).get('Labels') or {}).get(COMPOSE_SERVICE_LABEL, '')):
            labels = (container.get('Config') or {}).get('Labels') or {}
            state = container.get('State') or {}
            health = (state.get('Health') or {}).get('Status', 'no health check')
            rec.note(f"{labels.get(COMPOSE_SERVICE_LABEL, '?')}: {state.get('Status')} "
                     f"(exit {state.get('ExitCode')}, {health})")

    def step_up(self, rec):
        self.touched.add(self.c1.project)
        started = self.clock()
        background = self.runner.start(self.c1.args('up', '-d', '--wait', '--wait-timeout', self.args.up_timeout),
                                       env=self.env, cwd=str(ROOT))
        first_ready = first_ready_wall = None
        while background.poll() is None:
            if first_ready is None and self.http_ready() == 200:
                first_ready, first_ready_wall = self.clock() - started, utc_now()
            if self.clock() - started > self.args.up_timeout + 120:
                break           # `--wait-timeout` should have ended it; do not wait for ever on a hung command
            self.sleep(1)
        result = background.result(timeout=5)
        elapsed = self.clock() - started
        self.commands.append((' '.join(self.c1.args('up', '-d', '--wait', '--wait-timeout', self.args.up_timeout)),
                              result.returncode, elapsed))
        if first_ready is None and self.http_ready() == 200:
            first_ready, first_ready_wall = self.clock() - started, utc_now()
        self.facts['up_seconds'] = elapsed
        self.facts['first_ready_seconds'] = first_ready
        self.facts['first_ready_wall'] = first_ready_wall
        self.facts['up_ok'] = result.returncode == 0 or first_ready is not None
        rec.check(result.returncode == 0, f'`up -d --wait` exited 0 after {elapsed:.1f} s',
                  self.describe(result, '`up -d --wait`'))
        if result.returncode != 0 and first_ready is not None:
            rec.note('the installation answered /ready anyway; the steps after this one go on')
        rec.note(f'first /ready 200 seen {first_ready:.1f} s after the start of `up` (polled every 1 s)'
                 if first_ready is not None else 'no /ready 200 was seen during `up`')
        try:
            self._report_states(rec, self.c1.project)
        except CommandFailed as exc:
            rec.note(self.describe(exc.result, 'docker inspect'))
        if result.returncode != 0:
            for service in ('web', 'scheduler', 'postgres', 'init'):
                logs = self.dc(self.c1, 'logs', '--no-color', '--tail', '20', service, timeout=120)
                rec.note(f'logs {service}: ' + ' | '.join(tail_lines(logs.stdout + '\n' + logs.stderr, 6)))
        image = self.facts.get('image')
        if image:
            size = self.docker('image', 'inspect', '--format', '{{.Size}}|{{.Architecture}}', image)
            if size.returncode == 0:
                self.facts['image_size'] = size.stdout.strip()
                rec.note(f'image {image}: size|architecture {size.stdout.strip()}')

    def step_ready_health(self, rec):
        self.need('up_ok', 'the installation did not come up')
        status, _, body = self.http.request('GET', self.ready_url, timeout=5)
        rec.check(status == 200, '/ready answers 200', f'/ready answers {status}')
        check = ("import urllib.request, sys; r = urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=4); "
                 "sys.stdout.write(str(r.status) + ' ' + r.read().decode()[:200])")
        result = self.dc(self.c1, 'exec', '-T', 'scheduler', 'python', '-c', check, timeout=60)
        out = result.stdout.strip() if isinstance(result.stdout, str) else ''
        rec.check(result.returncode == 0 and out.startswith('200'),
                  "the scheduler's /health answers 200 from inside its container",
                  self.describe(result, "scheduler /health") if result.returncode != 0
                  else f'scheduler /health answered `{out[:80]}`')
        rec.note(f'scheduler /health body: {out[:120]}')

    def step_secrets_not_exposed(self, rec):
        self.need('up_ok', 'the installation did not come up')
        raw, _ = self.load_secrets(self.c1)
        self.state['raw_digests_first'] = digests_of(raw)
        values_ok = all(re.fullmatch(rb'[0-9a-f]{64}', v.strip()) for v in raw.values())
        rec.note(f'{len(raw)} raw secret file(s) read; every value is 64 lower-case hex characters: {values_ok}')
        if not rec.check(len(self.store) >= 2, f'{len(self.store)} distinct secret value(s) are tracked',
                         'fewer than two secret values were read: the comparison below would prove nothing'):
            return
        config = self.dc(self.c1, 'config', timeout=120)
        rec.check(config.returncode == 0, '`docker compose config` ran', self.describe(config, 'config'))
        if config.returncode == 0:
            hits = self.store.count_in(config.stdout) + self.store.count_in(config.stderr)
            rec.check(hits == 0, 'secret values found in `docker compose config`: 0',
                      f'secret values found in `docker compose config`: {hits}')
        self.inspect_project(self.c1.project)
        hits = self.store.count_in(self.last_inspect_text)
        rec.check(hits == 0, f'secret values found in `docker inspect` of {len(self.container_ids(self.c1.project))} '
                             f'container(s): 0', f'secret values found in `docker inspect`: {hits}')

    def step_role_not_superuser(self, rec):
        self.need('up_ok', 'the installation did not come up')
        rows = self.psql(self.c1, "SELECT usename, count(*) FROM pg_stat_activity WHERE datname = 'dashboard' "
                                  "AND backend_type = 'client backend' GROUP BY usename ORDER BY usename")
        users = {row[0]: row[1] for row in rows}
        rec.note(f'sessions on database `dashboard` by role: {users or "none"}')
        rec.check(set(users) == {'dashboard'}, 'the application is connected as the role `dashboard`, and no other',
                  f'sessions on `dashboard` are held by {sorted(users) or "no role"}, expected only `dashboard`')
        flags = self.psql(self.c1, "SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls "
                                   "FROM pg_roles WHERE rolname = 'dashboard'")
        rec.check(flags == [['f', 'f', 'f', 'f', 'f']],
                  'role `dashboard`: not superuser, no createdb, no createrole, no replication, no bypassrls',
                  f'role `dashboard` flags (super, createdb, createrole, replication, bypassrls): {flags}')
        supers = self.psql(self.c1, "SELECT rolname FROM pg_roles WHERE rolsuper AND rolname !~ '^pg_' ORDER BY 1")
        rec.note(f'superuser roles on the server: {[r[0] for r in supers]}')

    def step_ports(self, rec):
        self.need('up_ok', 'the installation did not come up')
        found = published_ports(self.inspect_project(self.c1.project))
        rec.note(f'published ports (service, host address, host port, container port): {found or "none"}')
        kc = str(self.keycloak_port)
        expected = sorted([('web', '127.0.0.1', str(self.args.port), '5000/tcp'),
                           ('keycloak', '127.0.0.1', kc, f'{kc}/tcp')])
        rec.check(sorted(found) == expected,
                  f'only web (127.0.0.1:{self.args.port} -> 5000) and keycloak (127.0.0.1:{kc} -> {kc}, the same port '
                  f'inside, so its one address works for the browser and the dashboard) are published',
                  f'published ports differ from {expected}')

    def _check_logs(self, rec, compose, label):
        for service in ('web', 'scheduler'):
            text = self.logs(compose, service)
            counts = log_findings(text)
            lines = len([line for line in text.splitlines() if line.strip()])
            bad = {k: v for k, v in counts.items() if v and k != 'migrations failed'}
            rec.check(not bad, f'{label} {service} log ({lines} lines): no worker kill, no read-only file system error',
                      f'{label} {service} log: {bad}')
            if counts['migrations failed']:
                rec.fail(f'{label} {service} log has {counts["migrations failed"]} "Failed to run database migrations" line(s)')
            if bad or counts['migrations failed']:
                hit = next((line for line in text.splitlines() if any(p.search(line) for _, p in LOG_FAILURE_PATTERNS)
                            or MIGRATION_FAILED.search(line)), '')
                rec.note(f'first matching line: {hit[:200]}')

    def step_logs_clean(self, rec):
        self.need('up_ok', 'the installation did not come up')
        self._check_logs(rec, self.c1, 'after the first start,')

    def step_first_migration(self, rec):
        self.need('up_ok', 'the installation did not come up')
        text = self.logs(self.c1, 'web')
        window = migration_window_seconds(text)
        self.facts['migration_window'] = window
        if window is not None:
            rec.note(f'from the web log: {window:.1f} s from the first "Checking for pending database migrations" '
                     f'line to the last "[MIGRATE]" line (an approximation: the log does not print an end marker)')
        else:
            rec.note('the web log does not hold both a "Checking for pending database migrations" line and a '
                     '"[MIGRATE]" line with a timestamp: the log-based figure is not available')
        container = self.service_container(self.c1.project, 'web')
        started = parse_rfc3339(((container or {}).get('State') or {}).get('StartedAt'))
        ready_wall = self.facts.get('first_ready_wall')
        if started and ready_wall:
            seconds = (ready_wall - started).total_seconds()
            self.facts['web_start_to_ready'] = seconds
            rec.note(f'web container start to the first /ready 200: {seconds:.1f} s (poll granularity about 1 s); '
                     f'this includes the first migration run on the empty database and gunicorn start')
        else:
            rec.note('the web container start time or the first /ready 200 time is missing: no start-to-ready figure')
        rec.check(window is not None or (started and ready_wall), 'a migration time was obtained',
                  'no migration time could be obtained from the logs or from /ready')

    def step_second_up(self, rec):
        self.need('up_ok', 'the installation did not come up')
        before = self.state.get('raw_digests_first')
        if not before:
            raise StepSkip('skipped: the first secret digests were not read')
        ids_before = {c.get('Id'): ((c.get('Config') or {}).get('Labels') or {}).get(COMPOSE_SERVICE_LABEL)
                      for c in self.inspect_project(self.c1.project)}
        init_before = (self.service_container(self.c1.project, 'init') or {}).get('State', {}).get('StartedAt')
        result = self.dc(self.c1, 'up', '-d', '--wait', '--wait-timeout', self.args.up_timeout,
                         timeout=self.args.up_timeout + 60)
        rec.check(result.returncode == 0, f'second `up -d --wait` exited 0 after {result.seconds:.1f} s',
                  self.describe(result, 'second up'))
        init_after = (self.service_container(self.c1.project, 'init') or {}).get('State', {}).get('StartedAt')
        rec.note(f'`init` ran again on the second `up`: {init_before != init_after}')
        ids_after = {c.get('Id') for c in self.inspect_project(self.c1.project)}
        recreated = [service for cid, service in ids_before.items() if cid not in ids_after]
        rec.note(f'containers recreated by the second `up`: {sorted(recreated) or "none"}')
        raw, _ = self.load_secrets(self.c1)
        after = digests_of(raw)
        rec.check(after == before, f'all {len(after)} raw secret files have the same digest as before the second `up`',
                  f'raw secret digests changed: names {sorted(n for n in set(before) | set(after) if before.get(n) != after.get(n))}')
        rec.check(self.wait_ready(60), '/ready is 200 after the second `up`', '/ready is not 200 after the second `up`')

    # ---- sign-in steps: written from the code, never run -------------------------------------------------------

    def _sign_in(self, rec, browser, username, password, new_password=None):
        """The browser walk of a person signing in. Returns the authorization URL Keycloak was sent to, or None."""
        base = self.dashboard_url
        login = browser.get(base + '/auth/login')
        if not rec.check(login.status == 200, 'the dashboard sign-in page answers 200',
                         f'GET /auth/login answered {login.status}'):
            return None
        token = find_csrf_token(login.text)
        if not rec.check(bool(token), 'the sign-in page carries a CSRF token', 'no csrf_token field on the sign-in page'):
            return None
        start = browser.post(base + '/auth/login', {'csrf_token': token})
        authorize = urllib.parse.urljoin(start.url, start.location) if start.location else ''
        if not rec.check(start.status in (302, 303) and bool(authorize),
                         'POST /auth/login redirects to the identity provider',
                         f'POST /auth/login answered {start.status} without a redirect'):
            return None
        page = browser.follow(start)
        form = form_with_field(page.text, 'password')
        if not rec.check(page.status == 200 and form is not None, "Keycloak's sign-in form is shown",
                         f'no sign-in form (status {page.status}, page title "{parse_forms(page.text).title.strip()[:80]}")'):
            return authorize
        fields = dict(form['fields'])
        fields['username'], fields['password'] = username, password
        page = browser.follow(browser.post(urllib.parse.urljoin(page.url, form['action']), fields))
        changed = False
        for _ in range(4):
            change = form_with_field(page.text, 'password-new')
            if change is None:
                break
            if new_password is None:
                rec.fail('Keycloak asks for a new password but none was given')
                return authorize
            fields = dict(change['fields'])
            fields['password-new'] = fields['password-confirm'] = new_password
            page = browser.follow(browser.post(urllib.parse.urljoin(page.url, change['action']), fields))
            changed = True
        if new_password is not None:
            rec.check(changed, 'Keycloak asked for a new password (the temporary one) and the new one was set',
                      'Keycloak did not ask for a new password: the first password was not temporary')
        if page.url.startswith(base):
            probe = browser.get(base + '/config/products')
            rec.check(probe.status == 200, 'signed in: an administrator page (/config/products) answers 200',
                      f'after sign-in /config/products answered {probe.status} (not signed in, or not an administrator)')
        else:
            rec.fail(f'sign-in ended on {urllib.parse.urlsplit(page.url).netloc} with title '
                     f'"{parse_forms(page.text).title.strip()[:80]}"')
        return authorize

    def _admin_temporary_password(self):
        result = self.dc(self.c1, 'run', '--rm', '-T', 'init', 'show', secret_output=True, timeout=120)
        if result.returncode != 0:
            raise CommandFailed(result)
        match = re.search(r'First administrator.*?temporary password: (\S+)', result.stdout)
        if not match:
            raise CommandFailed(CommandResult(result.args, 1, '', 'init show printed no first-administrator line',
                                              secret_output=True))
        self.store.add(match.group(1))
        return match.group(1)

    def step_sign_in_first_admin(self, rec):
        self.need('up_ok', 'the installation did not come up')
        temporary = self._admin_temporary_password()
        new_password = 'Aa1!' + uuid.uuid4().hex + uuid.uuid4().hex[:8]
        self.store.add(new_password)
        self.state['admin_password'] = new_password
        browser = Browser()
        with localhost_names_resolve_to_loopback():
            authorize = self._sign_in(rec, browser, 'admin', temporary, new_password)
        self.state['browser'] = browser
        self.state['authorize_url'] = authorize
        rec.note('user name: admin; the temporary password was read with `init show` and is not recorded here')

    def step_keycloak_issuer(self, rec):
        authorize = self.state.get('authorize_url')
        if not authorize:
            raise StepSkip('skipped: the sign-in step did not reach Keycloak')
        parts = urllib.parse.urlsplit(authorize)
        realm_path = parts.path.split('/protocol/')[0]
        discovery = f'{parts.scheme}://{parts.netloc}{realm_path}/.well-known/openid-configuration'
        with localhost_names_resolve_to_loopback():
            status, _, body = HttpClient().request('GET', discovery, timeout=10)
        if not rec.check(status == 200, 'the discovery document answers 200', f'{discovery} answered {status}'):
            return
        issuer = json.loads(body.decode('utf-8', 'replace')).get('issuer', '')
        expected = self.keycloak_url
        rec.check(issuer.startswith(expected + '/'), f'the issuer starts with {expected}/',
                  f'the issuer is {issuer}, expected a path below {expected}')

    def step_create_product_project_token(self, rec):
        browser = self.state.get('browser')
        if browser is None or not self.state.get('admin_password'):
            raise StepSkip('skipped: not signed in')
        base = self.dashboard_url
        name = 'acceptance-' + uuid.uuid4().hex[:8]
        self.state['product_name'] = name
        self.state['project_name'] = name + '-sample-service'
        with localhost_names_resolve_to_loopback():
            page = browser.get(base + '/config/products')
            csrf = find_csrf_token(page.text)
            if not rec.check(page.status == 200 and bool(csrf), 'the Projects page loads with a CSRF token',
                             f'/config/products answered {page.status}, csrf token present: {bool(csrf)}'):
                return
            created = browser.post(base + '/config/products/new', {'csrf_token': csrf, 'name': name})
            rec.check(created.status in (302, 303), f'Product `{name}` created (POST /config/products/new)',
                      f'POST /config/products/new answered {created.status}')
            page = browser.get(base + '/config/products')
            product_id = product_id_in(page.text, name)
            if product_id:
                made = browser.post(base + '/config/products', {
                    'csrf_token': csrf, 'action': 'create', 'name': self.state['project_name'],
                    'prod_type_id': product_id, 'dedup_enabled': '1'})
                rec.check(made.status in (302, 303),
                          f"Project `{self.state['project_name']}` created (POST /config/products, action create)",
                          f'creating the Project answered {made.status}')
            else:
                rec.note('the Product id could not be read from the Create Project form (layout assumption): the '
                         'Project is left for the import to create, as a CI upload does')
            page = browser.get(base + '/config/api-tokens')
            csrf = find_csrf_token(page.text)
            if not rec.check(page.status == 200 and bool(csrf), 'the API tokens page loads with a CSRF token',
                             f'/config/api-tokens answered {page.status}'):
                return
            made = browser.post(base + '/config/api-tokens/create', [
                ('csrf_token', csrf), ('name', 'acceptance-import'), ('scopes', 'import'), ('all_projects', '1')])
        token = issued_token_from(made.text)
        if rec.check(made.status == 200 and bool(token), 'an import token was created (shown once on the page)',
                     f'creating the token answered {made.status}; no token on the page'):
            self.store.add(token)
            self.state['api_token'] = token
            rec.note('the token value is held in memory only')

    def step_import_fixture(self, rec):
        token = self.state.get('api_token')
        if not token:
            raise StepSkip('skipped: no import token')
        content = FIXTURE.read_bytes()
        expected = fixture_finding_count()
        rec.check(expected == EXPECTED_FINDINGS, f'the fixture holds {expected} finding(s)',
                  f'the fixture holds {expected} finding(s), the script expects {EXPECTED_FINDINGS}')
        fields = [('product_name', self.state['product_name']), ('project_name', self.state['project_name']),
                  ('environment', 'acceptance'), ('scan_type', 'Trivy Scan'),
                  ('test_title', 'Trivy Filesystem Scan'), ('service', 'sample-service'),
                  ('close_old_findings', 'false')]
        content_type, body = multipart_body(fields, [('file', 'compose_01_trivy_report.json', content,
                                                      'application/json')])
        status, _, answer = self.http.request(
            'POST', f'http://127.0.0.1:{self.args.port}/api/v3/import-scan/', data=body, timeout=120,
            headers={'Content-Type': content_type, 'Authorization': f'Token {token}'})
        try:
            payload = json.loads(answer.decode('utf-8', 'replace'))
        except ValueError:
            payload = {}
        if not rec.check(status == 201, 'Import API v3 answered 201',
                         f"Import API v3 answered {status}: {str(payload.get('detail', ''))[:200]}"):
            return
        stats = payload.get('statistics') or {}
        total = (stats.get('after') or {}).get('total')
        rec.check(stats.get('new') == expected and total == expected,
                  f'the import reports {expected} new finding(s) and {expected} in total',
                  f"the import reports new={stats.get('new')}, total={total}, expected {expected}")
        rows = self.psql(self.c1, 'SELECT count(*) FROM n_finding', db='dashboard')
        rec.check(rows == [[str(expected)]], f'n_finding holds {expected} row(s)', f'n_finding count query returned {rows}')
        self.state['findings_expected'] = expected

    # ---- Run scan (--with-run-scan) ---------------------------------------------------------------------------------

    def dashboard_rows(self, sql):
        return self.psql(self.c1, sql, db='dashboard')

    def runner_rows(self):
        """[(name, executor, scanner_data, online, scanners JSON)] of the registered runners, oldest first. Online is
        the page's rule: a contact in the last 60 seconds (`scan_runner_registry.runner_status`)."""
        return self.dashboard_rows(
            "SELECT name, coalesce(executor, ''), coalesce(info::jsonb #>> '{features,scanner_data}', ''), "
            "CASE WHEN last_contact_at > (now() AT TIME ZONE 'UTC') - interval '60 seconds' THEN 'online' "
            "ELSE 'not online' END, coalesce((info::jsonb #> '{features,scanners}')::text, '{}') "
            'FROM scan_runner WHERE deleted_at IS NULL ORDER BY id')

    def announced_scanners(self, name=RUNNER_NAME):
        """What the runner `name` announces (the first runner when none has the name)."""
        rows = self.runner_rows()
        if not rows:
            return set()
        row = next((r for r in rows if r and r[0] == name), rows[0])
        try:
            return set(json.loads(row[4]))
        except (ValueError, TypeError, IndexError):
            return set()

    def runner_container_id(self):
        cid = self.state.get('runner_cid')
        if not cid:
            container = self.service_container(self.c1.project, RUNNER_SERVICE)
            cid = (container or {}).get('Id')
            self.state['runner_cid'] = cid
            self.state['runner_started'] = parse_rfc3339(((container or {}).get('State') or {}).get('StartedAt'))
        return cid

    def sample_runner_memory(self):
        """One `docker stats` reading of the runner; the highest is kept for the evidence."""
        cid = self.state.get('runner_cid')
        if not cid:
            return
        result = self.docker('stats', '--no-stream', '--format', '{{.MemUsage}}', cid, timeout=60)
        value = parse_mem_bytes(result.stdout if isinstance(result.stdout, str) else '') \
            if result.returncode == 0 else None
        if value is not None and value > (self.facts.get('runner_peak_memory') or 0):
            self.facts['runner_peak_memory'] = value

    def data_sizes(self):
        """{component: bytes} of the runner's live data generations, and `.stage` (a download in progress)."""
        paths = [f'{RUNNER_DATA_DIR}/gen/{component}' for component in DATA_COMPONENTS] + [f'{RUNNER_DATA_DIR}/.stage']
        result = self.dc(self.c1, 'exec', '-T', RUNNER_SERVICE, 'du', '-s', '-B1', *paths, timeout=300)
        sizes = parse_du(result.stdout if isinstance(result.stdout, str) else '')
        named = {}
        for path, size in sizes.items():
            name = path.rsplit('/', 1)[-1]
            named[name] = size
        return named

    def note_data_sizes(self, rec, sizes, when):
        parts = [f'{name} {human_bytes(sizes[name])}' for name in DATA_COMPONENTS if name in sizes]
        total = sum(sizes.get(name, 0) for name in DATA_COMPONENTS)
        rec.note(f'scanner data {when} (`du` in the runner): ' + (', '.join(parts) or 'none yet')
                 + f'; together {human_bytes(total)} ({total} bytes)'
                 + (f'; a download in progress holds {human_bytes(sizes[".stage"])}' if sizes.get('.stage') else ''))
        return total

    def step_runner_online(self, rec):
        self.need('up_ok', 'the installation did not come up')
        deadline = self.clock() + 180
        while True:
            rows = self.runner_rows()
            if (rows and rows[0][3] == 'online') or self.clock() >= deadline:
                break
            self.sleep(5)
        if not rec.check(len(rows) == 1, 'exactly one runner is registered',
                         f'{len(rows)} runner(s) are registered, expected one'):
            return
        name, executor, scanner_data, online, scanners = rows[0]
        rec.check(name == RUNNER_NAME, f'its name is `{name}`', f'its name is `{name}`, expected `{RUNNER_NAME}`')
        rec.check(executor == 'in-process', 'its executor is `in-process`', f'its executor is `{executor}`')
        rec.check(scanner_data == 'cache', 'it keeps its own scanner data (`cache`)',
                  f'it announces scanner data `{scanner_data}`, expected `cache`')
        rec.check(online == 'online', 'it is online (a contact in the last 60 seconds)', 'it is not online')
        rec.note(f'scanners it announces now: {", ".join(sorted(json.loads(scanners))) or "none"}')
        settings = dict((row[0], row[1]) for row in self.dashboard_rows(
            "SELECT key, coalesce(value, '') FROM system_setting WHERE key IN "
            "('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_SCANNERS') ORDER BY key") if len(row) >= 2)
        rec.note(f"settings rows: MANUAL_SCAN_ENABLED={settings.get('MANUAL_SCAN_ENABLED', '(none)')}, "
                 f"MANUAL_SCAN_SCANNERS={settings.get('MANUAL_SCAN_SCANNERS', '(none)')}")
        enabled = {s.strip() for s in settings.get('MANUAL_SCAN_SCANNERS', '').replace('\n', ',').split(',') if s.strip()}
        rec.check(settings.get('MANUAL_SCAN_ENABLED', '').lower() == 'true' and enabled == set(RUN_SCAN_SCANNERS),
                  f'Run scan is on with {", ".join(RUN_SCAN_SCANNERS)} (set by `runner-init`)',
                  'Run scan is not on with the scanners runner.box.yml names')
        self.runner_container_id()
        started = self.state.get('runner_started')
        if started:
            rec.note(f'the runner container started {(utc_now() - started).total_seconds():.0f} s ago')
        self.facts['runner_online'] = online == 'online'

    def step_git_stand_in(self, rec):
        self.need('up_ok', 'the installation did not come up')
        project = self.c1.project
        config = self.dc(self.c1, 'config', '--format', 'json', timeout=120)
        if config.returncode != 0:
            raise CommandFailed(config)
        image = ((json.loads(config.stdout).get('services') or {}).get(RUNNER_SERVICE) or {}).get('image')
        if not rec.check(bool(image), f'the runner image named by the file: {image}', 'no runner image in the file'):
            return
        self.facts['runner_image'] = image
        size = self.docker('image', 'inspect', '--format', '{{.Size}}', image)
        if size.returncode == 0 and size.stdout.strip().isdigit():
            self.facts['runner_image_size'] = int(size.stdout.strip())
        networks = self.docker('network', 'ls', '--filter', f'label={COMPOSE_PROJECT_LABEL}={project}',
                               '--filter', 'label=com.docker.compose.network=runner', '--format', '{{.Name}}')
        names = [line.strip() for line in networks.stdout.splitlines() if line.strip()] \
            if networks.returncode == 0 else []
        if not rec.check(len(names) == 1, f'the installation\'s `runner` network: {names[0] if names else "?"}',
                         f'the `runner` network of {project} was not found exactly once: {names}'):
            return
        # The made-up token: never a real one, held in memory only. The stand-in gets its SHA-256 alone.
        token = 'acceptance-made-up-' + uuid.uuid4().hex
        self.store.add(token)
        self.state['scm_token'] = token
        name = f'{project}-git-stand-in'
        create = self.docker(
            'create', '--name', name, '--label', f'{STAND_IN_LABEL}={project}', '--init',
            '--network', names[0], '--network-alias', STAND_IN_HOST, '--user', STAND_IN_USER,
            '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--memory', '256m',
            '--pids-limit', '256', '--env', f'{STAND_IN_TOKEN_ENV}={hashlib.sha256(token.encode()).hexdigest()}',
            '--entrypoint', 'python3', image, '/' + STAND_IN_PATH)
        if create.returncode != 0:
            raise CommandFailed(create)
        self.stand_in = name
        copied = self.docker('cp', '-', f'{name}:/', input_bytes=stand_in_archive())
        if copied.returncode != 0:
            raise CommandFailed(copied)
        started = self.docker('start', name)
        if started.returncode != 0:
            raise CommandFailed(started)
        deadline = self.clock() + 120
        ready = None
        while ready is None:
            logs = self.docker('logs', name)
            ready = parse_stand_in_ready(logs.stdout)
            if ready is not None or self.clock() >= deadline:
                break
            self.sleep(2)
        if not rec.check(ready is not None, 'the stand-in serves (it made its CA, its certificate and the repository)',
                         'the stand-in did not report ready within 120 s: '
                         + ' | '.join(tail_lines((logs.stdout or '') + '\n' + (logs.stderr or ''), 6))):
            return
        self.state['stand_in'] = ready
        rec.note(f'container `{name}` from the runner image, user {STAND_IN_USER}, no capability, on `{names[0]}` '
                 f'as `{STAND_IN_HOST}`; it is not part of the Compose project and has no published port')
        rec.note(f"repository `{ready.get('repository')}` on `{ready.get('branch')}`, commit {ready['commit']}, "
                 f"files: {', '.join(ready.get('files') or [])}")
        rec.note('the token is made up for this run (`acceptance-made-up-` and 32 random hexadecimal characters); '
                 'the stand-in holds only its SHA-256')

    def step_connection_and_environment(self, rec):
        browser, ready, token = self.state.get('browser'), self.state.get('stand_in'), self.state.get('scm_token')
        if browser is None or not self.state.get('admin_password'):
            raise StepSkip('skipped: not signed in')
        if not ready or not token:
            raise StepSkip('skipped: the stand-in git host is not serving')
        if not self.state.get('project_name'):
            raise StepSkip('skipped: no Project was made')
        base = self.dashboard_url
        web_url = f'https://{STAND_IN_HOST}:{STAND_IN_PORT}'
        repo_url = f'{web_url}/{STAND_IN_REPOSITORY}.git'
        with localhost_names_resolve_to_loopback():
            page = browser.get(base + '/config/integrations/new')
            csrf = find_csrf_token(page.text)
            if not rec.check(page.status == 200 and bool(csrf), 'Integrations › Connections › new loads with a CSRF token',
                             f'/config/integrations/new answered {page.status}'):
                return
            saved = browser.post(base + '/config/integrations/new', [
                ('csrf_token', csrf), ('provider', 'gitlab'), ('edition', 'self_hosted'), ('name', CONNECTION_NAME),
                ('web_url', web_url), ('api_url', ''), ('auth_kind', 'private_token'), ('secret', token),
                ('ca_bundle_pem', ready['ca_pem'].strip()), ('scm_enabled', '1'), ('enabled', '1')])
            if not rec.check(saved.status in (302, 303) and '/edit' in saved.location,
                             f'the GitLab connection `{CONNECTION_NAME}` for {web_url} was saved, with the stand-in\'s '
                             f'CA in its CA bundle field and the made-up token as its credential',
                             f'saving the connection answered {saved.status}: '
                             f'{self.store.scrub(" | ".join(page_messages(saved.text)))}'):
                return
            rows = self.dashboard_rows(
                'SELECT provider, host, enabled, scm_enabled, issues_enabled, ca_bundle_pem IS NOT NULL '
                f'FROM n_integration_connection WHERE name = {sql_literal(CONNECTION_NAME)}')
            rec.check(rows == [['gitlab', STAND_IN_HOST, 't', 't', 'f', 't']],
                      'stored: GitLab, its host, enabled, reads repositories, no issues, a CA bundle',
                      f'the stored connection is {rows}')
            project = self.dashboard_rows(
                f"SELECT id FROM n_product WHERE name = {sql_literal(self.state['project_name'])}")
            if not rec.check(len(project) == 1, f"the Project `{self.state['project_name']}` has id {project[0][0] if project else '?'}",
                             f'the Project was not found once: {project}'):
                return
            project_id = project[0][0]
            url = f'{base}/config/products/{project_id}/environments'
            page = browser.get(url)
            csrf = find_csrf_token(page.text)
            if not rec.check(page.status == 200 and bool(csrf), 'Environment Management loads with a CSRF token',
                             f'{url} answered {page.status}'):
                return
            made = browser.post(url, [('csrf_token', csrf), ('action', 'create'), ('name', SCAN_ENVIRONMENT),
                                      ('type', 'ci_cd'), ('status', 'active'), ('description', ''),
                                      ('source_code_management_uri', repo_url)])
            rec.check(made.status in (302, 303), f'the Environment `{SCAN_ENVIRONMENT}` was created with the repository '
                                                 f'address {repo_url}',
                      f'creating the Environment answered {made.status}')
        rows = self.dashboard_rows(
            f'SELECT id, coalesce(source_code_management_uri, \'\') FROM n_environment WHERE product_id = '
            f'{int(project_id)} AND name = {sql_literal(SCAN_ENVIRONMENT)}')
        if rec.check(len(rows) == 1 and rows[0][1] == repo_url, f'stored with that address (id {rows[0][0] if rows else "?"})',
                     f'the stored Environment is {rows}'):
            self.state['scan_environment_id'] = int(rows[0][0])

    def _scan(self, rec, scanner):
        browser, environment_id = self.state.get('browser'), self.state.get('scan_environment_id')
        if browser is None or not environment_id:
            raise StepSkip('skipped: no Environment with a repository address')
        if scanner in DATA_SCANNERS and not self.facts.get('scanner_data_ready'):
            raise StepSkip(f'skipped: the runner does not announce {scanner} (its scanner data is not there)')
        base = self.dashboard_url
        with localhost_names_resolve_to_loopback():
            form_url = f'{base}/scans/run?environment_id={environment_id}&scanner={urllib.parse.quote(scanner)}'
            page = browser.get(form_url)
            form = next((f for f in parse_forms(page.text).forms if f['id'] == 'scanSubmit'), None)
            if not rec.check(page.status == 200 and form is not None, 'the Run scan form loads',
                             f'the Run scan form answered {page.status}, form found: {form is not None}'):
                return
            fields = {name: value for name, value in form['fields']}
            fields.update({'environment_id': str(environment_id), 'ref': STAND_IN_BRANCH, 'scope': '',
                           'scanner': scanner})
            posted = list(fields.items())
            if scanner == 'Semgrep':
                rulesets = checked_values(page.text, 'semgrep_rulesets')
                rec.note(f'Semgrep rulesets ticked by the form: {", ".join(rulesets) or "none"}')
                posted += [('semgrep_rulesets', value) for value in rulesets]
            started_wall = utc_now()
            answer = browser.post(base + '/scans/run', posted)
            job_id = job_id_from_location(answer.location) if answer.status in (302, 303) else None
            if job_id is None:
                shown = browser.follow(answer)
                rec.fail(f'Run scan did not queue a scan (answer {answer.status}): '
                         f'{self.store.scrub(" | ".join(page_messages(shown.text))) or "no message on the page"}')
                return
        rec.note(f'scan #{job_id} queued from the form (scanner {scanner}, branch {STAND_IN_BRANCH}, whole repository)')
        deadline = self.clock() + self.args.scan_timeout
        status = ''
        while True:
            self.sample_runner_memory()
            rows = self.dashboard_rows(
                "SELECT status, coalesce(runner_state, ''), coalesce(runner_failure_reason, ''), "
                "coalesce(commit_sha, ''), coalesce(round(extract(epoch FROM (finished_at - created_at)))::text, '') "
                f'FROM manual_scan_job WHERE id = {int(job_id)}')
            status = rows[0][0] if rows else ''
            if status in JOB_TERMINAL or self.clock() >= deadline:
                break
            self.sleep(5)
        waited = (utc_now() - started_wall).total_seconds()
        if not rows:
            rec.fail(f'scan #{job_id} is not in the database')
            return
        _, runner_state, failure, commit, seconds = rows[0]
        rec.note(f'scan #{job_id}: status `{status}`, runner state `{runner_state}`'
                 + (f', runner failure `{failure}`' if failure else '')
                 + (f', {seconds} s from queued to finished' if seconds else '') + f' (seen after {waited:.0f} s)')
        rec.check(status == 'succeeded', f'scan #{job_id} ended `succeeded`',
                  f'scan #{job_id} ended `{status}`' if status in JOB_TERMINAL
                  else f'scan #{job_id} did not end within {self.args.scan_timeout} s (status `{status}`)')
        expected_commit = (self.state.get('stand_in') or {}).get('commit')
        rec.check(commit == expected_commit, 'it scanned the commit the stand-in serves',
                  f'it recorded commit {commit or "(none)"}, the stand-in serves {expected_commit}')
        if self.facts.get('dast_runner_online'):
            # --with-dast: the DAST runner is online now, and a repository scan must still go to the box's own runner.
            taken = self.job_runner_name(job_id)
            rec.check(taken == RUNNER_NAME, f'it ran on `{RUNNER_NAME}` while `{DAST_RUNNER_NAME}` was online',
                      f'it ran on `{taken or "(no runner)"}`, expected `{RUNNER_NAME}`')
        for task in self.dashboard_rows(
                "SELECT scanner, status, coalesce(exit_code::text, ''), "
                "regexp_replace(left(coalesce(error, ''), 200), '[|\\n\\r]', ' ', 'g') "
                f'FROM manual_scan_task WHERE job_id = {int(job_id)} ORDER BY id'):
            task_scanner, task_status, exit_code, error = (task + ['', '', '', ''])[:4]
            rec.check(task_status == 'succeeded', f'task {task_scanner}: `{task_status}`, exit code {exit_code or "-"}',
                      f'task {task_scanner}: `{task_status}`, exit code {exit_code or "-"}: '
                      f'{self.store.scrub(error)}')
        counts = self.findings_by_type()
        found = counts.get(SCAN_TOOL_NAMES[scanner], 0)
        rec.check(found > 0, f'{found} finding(s) of `{SCAN_TOOL_NAMES[scanner]}` on the Environment',
                  f'no finding of `{SCAN_TOOL_NAMES[scanner]}` on the Environment')
        self.state.setdefault('scans', {})[scanner] = {'job': job_id, 'status': status, 'seconds': seconds}

    def job_runner_name(self, job_id):
        rows = self.dashboard_rows(
            "SELECT coalesce(r.name, '') FROM manual_scan_job j LEFT JOIN scan_runner r ON r.id = j.runner_id "
            f'WHERE j.id = {int(job_id)}')
        return rows[0][0] if rows and rows[0] else ''

    def findings_by_type(self, environment_id=None):
        environment_id = environment_id or self.state.get('scan_environment_id')
        if not environment_id:
            return {}
        rows = self.dashboard_rows(
            "SELECT coalesce(st.name, '?'), count(f.id) FROM n_finding f JOIN n_test t ON t.id = f.test_id "
            f'LEFT JOIN n_scan_tool st ON st.id = t.scan_tool_id WHERE t.environment_id = {int(environment_id)} '
            'GROUP BY 1 ORDER BY 1')
        return {row[0]: int(row[1]) for row in rows if len(row) == 2 and row[1].isdigit()}

    def step_scan_semgrep(self, rec):
        self._scan(rec, 'Semgrep')

    def step_scan_gitleaks(self, rec):
        self._scan(rec, 'Gitleaks')

    def step_scan_trivy(self, rec):
        self._scan(rec, 'Trivy')

    def step_scanner_data_ready(self, rec):
        if not self.facts.get('runner_online'):
            raise StepSkip('skipped: the runner is not online')
        self.runner_container_id()
        started = self.clock()
        deadline = started + self.args.scanner_data_timeout
        announced = self.announced_scanners()
        self.sample_runner_memory()
        while not set(DATA_SCANNERS) <= announced and self.clock() < deadline:
            self.sleep(15)
            self.sample_runner_memory()
            announced = self.announced_scanners()
        waited = self.clock() - started
        ready = set(DATA_SCANNERS) <= announced
        runner_started = self.state.get('runner_started')
        since_start = (utc_now() - runner_started).total_seconds() if runner_started else None
        rec.check(ready, f'the runner announces {", ".join(DATA_SCANNERS)} (this step waited {waited:.0f} s'
                         + (f'; {since_start:.0f} s after the runner container started' if since_start else '') + ')',
                  f'the runner does not announce {", ".join(DATA_SCANNERS)} after {waited:.0f} s '
                  f'(--scanner-data-timeout {self.args.scanner_data_timeout})')
        rec.note(f'scanners announced: {", ".join(sorted(announced)) or "none"}')
        self.facts['scanner_data_ready'] = ready
        if since_start is not None and ready:
            self.facts['scanner_data_ready_seconds'] = since_start
        summary = runner_log_summary(self.logs(self.c1, RUNNER_SERVICE, timestamps=False))
        for component in DATA_COMPONENTS:
            times = summary['refreshed'].get(component)
            rec.note(f'{component}: ' + (f'downloaded in {", ".join(str(t) for t in times)} s (runner log)' if times
                                         else 'no finished download in the runner log yet')
                     + (f'; {summary["failed"][component]} failed attempt(s)' if summary['failed'].get(component) else ''))
        sizes = self.data_sizes()
        self.facts['data_sizes_ready'] = sizes
        self.note_data_sizes(rec, sizes, 'when Trivy was announced')

    def step_scan_findings(self, rec):
        if not self.state.get('scan_environment_id'):
            raise StepSkip('skipped: no Environment with a repository address')
        counts = self.findings_by_type()
        rec.note('findings on the Environment by scanner (its `n_scan_tool` row): '
                 + (', '.join(f'{name} {count}' for name, count in sorted(counts.items())) or 'none'))
        for scanner in RUN_SCAN_SCANNERS:
            kind = SCAN_TOOL_NAMES[scanner]
            rec.check(counts.get(kind, 0) > 0, f'{scanner}: {counts.get(kind, 0)} finding(s) of `{kind}`',
                      f'{scanner}: no finding of `{kind}`')
        total = self.dashboard_rows('SELECT count(*) FROM n_finding')
        if total and total[0] and total[0][0].isdigit():
            # The later checks (restart, restore) compare against every finding, the fixture's and the scans'.
            self.state['findings_expected'] = int(total[0][0])
            rec.note(f'findings in the installation now: {total[0][0]} (the fixture upload and the scans)')

    def step_runner_log_clean(self, rec):
        if not self.facts.get('runner_online'):
            raise StepSkip('skipped: the runner is not online')
        text = self.logs(self.c1, RUNNER_SERVICE, timestamps=False)
        summary = runner_log_summary(text)
        lines = len([line for line in text.splitlines() if line.strip()])
        rec.check(not summary['errors'], f'runner log ({lines} lines): no error line',
                  f'runner log: {len(summary["errors"])} error line(s), the first: '
                  f'{self.store.scrub(summary["errors"][0])[:240] if summary["errors"] else ""}')
        rec.note(f'warning lines: {len(summary["warnings"])}'
                 + (f'; the first: {self.store.scrub(summary["warnings"][0])[:240]}' if summary['warnings'] else ''))
        for component in DATA_COMPONENTS:
            times = summary['refreshed'].get(component)
            rec.note(f'{component}: ' + (f'downloaded in {", ".join(str(t) for t in times)} s' if times
                                         else 'not downloaded (yet)'))
        used = {c for scanner in RUN_SCAN_SCANNERS for c in SCANNER_COMPONENTS.get(scanner, ())}
        unused = [c for c in DATA_COMPONENTS if c in summary['refreshed'] and c not in used]
        if unused:
            readers = {c: [s for s, cs in SCANNER_COMPONENTS.items() if c in cs] for c in unused}
            rec.note('downloaded although no scanner that is on reads it: '
                     + ', '.join(f'{c} (read by {" and ".join(readers[c])})' for c in unused))
        sizes = self.data_sizes()
        self.facts['data_sizes_final'] = sizes
        self.note_data_sizes(rec, sizes, 'at this step')
        if self.stand_in:
            served = stand_in_requests(self.docker('logs', self.stand_in).stdout)
            rec.note('the stand-in served: ' + (', '.join(f'{m} {k} {s} ({a}) x{n}' for (m, k, s, a), n
                                                          in sorted(served.items())) or 'nothing'))
            refused = sum(n for (_, _, _, auth), n in served.items() if auth == 'refused')
            rec.check(refused == 0, 'no request came with a wrong credential',
                      f'{refused} request(s) came with a credential that is not the token')
            clones = sum(n for (m, k, s, a), n in served.items() if m == 'POST' and k == 'git:git-upload-pack'
                         and s == '200' and a == 'ok')
            rec.check(clones >= len(RUN_SCAN_SCANNERS), f'{clones} clone(s) with the token (git-upload-pack, 200)',
                      f'{clones} clone(s) with the token, expected at least {len(RUN_SCAN_SCANNERS)}')
        if self.facts.get('runner_peak_memory'):
            rec.note(f"the runner's highest memory reading while the scans ran or the data downloaded: "
                     f"{human_bytes(self.facts['runner_peak_memory'])} (docker stats, sampled every 5 to 15 s)")

    def step_run_scan_no_secret(self, rec):
        if not self.state.get('scm_token'):
            raise StepSkip('skipped: no made-up token was made')
        token = self.state['scm_token']
        config = self.dc(self.c1, 'config', timeout=120)
        texts = {'`docker compose config`': (config.stdout or '') + (config.stderr or '')}
        self.inspect_project(self.c1.project)
        texts[f'`docker inspect` of {len(self.container_ids(self.c1.project))} container(s)'] = self.last_inspect_text
        logs = self.dc(self.c1, 'logs', '--no-color', timeout=300)
        texts['the logs of every service'] = (logs.stdout or '') + (logs.stderr or '')
        if self.stand_in:
            inspect = self.docker('inspect', self.stand_in, secret_output=True)
            texts['`docker inspect` of the stand-in'] = inspect.stdout or ''
            stand_logs = self.docker('logs', self.stand_in)
            texts["the stand-in's log"] = (stand_logs.stdout or '') + (stand_logs.stderr or '')
        rec.note(f'{len(self.store)} secret value(s) are tracked: the installation\'s, the administrator\'s password, '
                 f'the import token and the made-up token')
        for label, text in texts.items():
            hits = self.store.count_in(text)
            rec.check(hits == 0, f'secret values in {label}: 0',
                      f'secret values in {label}: {hits}' + (' (the made-up token among them)' if token in text else ''))

    def step_git_stand_in_removed(self, rec):
        if not self.stand_in:
            raise StepSkip('skipped: no stand-in was started')
        removed = self.docker('rm', '-f', '-v', self.stand_in)
        rec.check(removed.returncode == 0, f'`docker rm -f` of `{self.stand_in}` exited 0',
                  self.describe(removed, 'docker rm'))
        left = self.docker('ps', '-a', '-q', '--filter', f'label={STAND_IN_LABEL}={self.c1.project}')
        if rec.check(left.returncode == 0 and not left.stdout.strip(), 'no stand-in container is left',
                     f'a stand-in container is left: {left.stdout.strip()}'):
            self.stand_in = None

    # ---- DAST (--with-dast) -------------------------------------------------------------------------------------

    def _runner_image_and_network(self, rec):
        """(the runner image the file names, the installation's `runner` network), or (None, None) after a failed check."""
        project = self.c1.project
        config = self.dc(self.c1, 'config', '--format', 'json', timeout=120)
        if config.returncode != 0:
            raise CommandFailed(config)
        image = ((json.loads(config.stdout).get('services') or {}).get(RUNNER_SERVICE) or {}).get('image')
        if not rec.check(bool(image), f'the runner image named by the file: {image}', 'no runner image in the file'):
            return None, None
        networks = self.docker('network', 'ls', '--filter', f'label={COMPOSE_PROJECT_LABEL}={project}',
                               '--filter', 'label=com.docker.compose.network=runner', '--format', '{{.Name}}')
        names = [line.strip() for line in networks.stdout.splitlines() if line.strip()] \
            if networks.returncode == 0 else []
        if not rec.check(len(names) == 1, f'the installation\'s `runner` network: {names[0] if names else "?"}',
                         f'the `runner` network of {project} was not found exactly once: {names}'):
            return None, None
        return image, names[0]

    def dast_runner_container_id(self):
        cid = self.state.get('dast_runner_cid')
        if not cid:
            container = self.service_container(self.c1.project, DAST_RUNNER_SERVICE)
            cid = (container or {}).get('Id')
            self.state['dast_runner_cid'] = cid
        return cid

    def sample_dast_runner_memory(self):
        """One `docker stats` reading of the DAST runner; the highest is kept for the evidence."""
        cid = self.state.get('dast_runner_cid')
        if not cid:
            return
        result = self.docker('stats', '--no-stream', '--format', '{{.MemUsage}}', cid, timeout=60)
        value = parse_mem_bytes(result.stdout if isinstance(result.stdout, str) else '') \
            if result.returncode == 0 else None
        if value is not None and value > (self.facts.get('dast_runner_peak_memory') or 0):
            self.facts['dast_runner_peak_memory'] = value

    def step_dast_target(self, rec):
        self.need('up_ok', 'the installation did not come up')
        project = self.c1.project
        image, network = self._runner_image_and_network(rec)
        if not image:
            return
        name = f'{project}-dast-target'
        create = self.docker(
            'create', '--name', name, '--label', f'{DAST_TARGET_LABEL}={project}', '--init',
            '--network', network, '--network-alias', DAST_TARGET_HOST, '--user', STAND_IN_USER,
            '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--memory', '128m',
            '--pids-limit', '128', '--entrypoint', 'python3', image, '-I', '/' + DAST_TARGET_PATH)
        if create.returncode != 0:
            raise CommandFailed(create)
        self.dast_target = name
        copied = self.docker('cp', '-', f'{name}:/', input_bytes=stand_in_archive(DAST_TARGET_PROGRAM, DAST_TARGET_PATH))
        if copied.returncode != 0:
            raise CommandFailed(copied)
        started = self.docker('start', name)
        if started.returncode != 0:
            raise CommandFailed(started)
        deadline = self.clock() + 60
        ready = None
        while ready is None:
            logs = self.docker('logs', name)
            ready = parse_target_ready(logs.stdout)
            if ready is not None or self.clock() >= deadline:
                break
            self.sleep(2)
        if not rec.check(ready is not None, 'the target serves', 'the target did not report ready within 60 s: '
                         + ' | '.join(tail_lines((logs.stdout or '') + '\n' + (logs.stderr or ''), 6))):
            return
        inspected = self.docker('inspect', '--format', '{{json .NetworkSettings.Networks}}', name)
        address = container_address(inspected.stdout if inspected.returncode == 0 else '', network)
        if not rec.check(bool(address), f'its address on `{network}`: {address}',
                         f'the target has no address on `{network}`'):
            return
        self.state['dast_target_address'] = address
        rec.note(f'container `{name}` from the runner image, user {STAND_IN_USER}, no capability, on `{network}` as '
                 f'`{DAST_TARGET_HOST}`, plain http on port {DAST_TARGET_PORT}; it is not part of the Compose project and '
                 f'has no published port')
        rec.note(f"paths it serves: {', '.join(ready.get('paths') or [])}")

    def step_dast_profile_up(self, rec):
        address = self.state.get('dast_target_address')
        if not address:
            raise StepSkip('skipped: the DAST target is not serving')
        plain = self.dc(self.c1, 'config', '--services', timeout=120)
        profiled = self.dc(self.c1, 'config', '--services', profiles=DAST_PROFILE, timeout=120)
        for result in (plain, profiled):
            if result.returncode != 0:
                raise CommandFailed(result)
        plain_services = set(plain.stdout.split())
        profile_services = set(profiled.stdout.split()) - plain_services
        rec.check(not plain_services & set(DAST_PROFILE_SERVICES) and profile_services == set(DAST_PROFILE_SERVICES),
                  f'without the profile none of its services is in the project; with it: '
                  f'{", ".join(sorted(profile_services))}',
                  f'services without the profile: {sorted(plain_services & set(DAST_PROFILE_SERVICES))}; '
                  f'added by the profile: {sorted(profile_services)}')
        config = self.dc(self.c1, 'config', '--format', 'json', profiles=DAST_PROFILE, timeout=120)
        if config.returncode != 0:
            raise CommandFailed(config)
        zap_image = ((json.loads(config.stdout).get('services') or {}).get(DAST_RUNNER_SERVICE) or {}).get('image')
        self.facts['zap_image'] = zap_image
        before = self.docker('image', 'inspect', '--format', '{{.Size}}', zap_image) if zap_image else None
        self.facts['zap_image_present_before'] = bool(before and before.returncode == 0)
        cidr = f'{address}/32'
        env = dict(self.env, **{DAST_CIDRS_VARIABLE: cidr})
        self.state['dast_profile_started'] = True
        up = self.dc(self.c1, 'up', '-d', '--wait', '--wait-timeout', self.args.up_timeout, profiles=DAST_PROFILE,
                     env=env, timeout=self.args.up_timeout + 60)
        self.facts['dast_up_seconds'] = up.seconds
        if not rec.check(up.returncode == 0, f'`--profile dast up -d --wait` exited 0 after {up.seconds:.1f} s',
                         self.describe(up, '--profile dast up')):
            return
        rec.note(f'{DAST_CIDRS_VARIABLE}={cidr} was set in the environment of that one command (the target '
                 f'container\'s one address); RUNNER_DAST_ALLOW_PRIVATE_TARGETS was not set (its default is false)')
        size = self.docker('image', 'inspect', '--format', '{{.Size}}', zap_image) if zap_image else None
        if size is not None and size.returncode == 0 and size.stdout.strip().isdigit():
            self.facts['zap_image_size'] = int(size.stdout.strip())
        rec.note(f'ZAP image {zap_image}: '
                 + ('already on this machine before the command' if self.facts['zap_image_present_before']
                    else 'pulled by the command')
                 + (f", {self.facts['zap_image_size']} bytes (docker image inspect)" if self.facts.get('zap_image_size')
                    else ''))
        by_service = {}
        for container in self.inspect_project(self.c1.project):
            labels = (container.get('Config') or {}).get('Labels') or {}
            by_service[labels.get(COMPOSE_SERVICE_LABEL)] = container
        for service in DAST_PROFILE_SERVICES:
            state = (by_service.get(service) or {}).get('State') or {}
            if service == DAST_RUNNER_SERVICE:
                rec.check(state.get('Status') == 'running', f'{service}: running',
                          f"{service}: {state.get('Status') or 'no container'}")
            else:
                rec.check(state.get('Status') == 'exited' and state.get('ExitCode') == 0, f'{service}: ran once, exit 0',
                          f"{service}: {state.get('Status') or 'no container'}, exit {state.get('ExitCode')}")
        runner_env = ((by_service.get(DAST_RUNNER_SERVICE) or {}).get('Config') or {}).get('Env') or []
        rec.check(f'SCAN_RUNNER_ALLOWED_TARGET_CIDRS={cidr}' in runner_env
                  and 'SCAN_RUNNER_ALLOW_PRIVATE_TARGETS=false' in runner_env,
                  f'the DAST runner allows {cidr} and no other private address',
                  'the DAST runner\'s guard settings are not the ones the command gave')
        networks = (((by_service.get(DAST_RUNNER_SERVICE) or {}).get('NetworkSettings') or {}).get('Networks') or {})
        rec.check(list(networks) == [f'{self.c1.project}_runner'], f'the DAST runner is on `{self.c1.project}_runner` only',
                  f'the DAST runner is on {sorted(networks)}')
        self.dast_runner_container_id()
        self.facts['dast_up_ok'] = True

    def step_dast_runner_online(self, rec):
        if not self.facts.get('dast_up_ok'):
            raise StepSkip('skipped: the dast profile did not come up')
        sql = ("SELECT name, coalesce(executor, ''), coalesce(tag_list::text, '[]'), run_untagged::text, "
               "CASE WHEN last_contact_at > (now() AT TIME ZONE 'UTC') - interval '60 seconds' THEN 'online' "
               "ELSE 'not online' END, coalesce((info::jsonb #> '{features,scanners}')::text, '{}') "
               'FROM scan_runner WHERE deleted_at IS NULL ORDER BY id')
        deadline = self.clock() + 180
        while True:
            rows = {row[0]: row for row in self.dashboard_rows(sql) if len(row) >= 6}
            dast = rows.get(DAST_RUNNER_NAME)
            if (dast and dast[4] == 'online') or self.clock() >= deadline:
                break
            self.sleep(5)
        rec.check(set(rows) == {RUNNER_NAME, DAST_RUNNER_NAME}, f'two runners: {", ".join(sorted(rows))}',
                  f'the runners are {sorted(rows)}, expected {RUNNER_NAME} and {DAST_RUNNER_NAME}')
        if not rec.check(dast is not None, f'`{DAST_RUNNER_NAME}` is registered', f'no runner `{DAST_RUNNER_NAME}`'):
            return
        _, executor, tags, untagged, online, scanners = dast[:6]
        try:
            announced = json.loads(scanners)
        except ValueError:
            announced = {}
        rec.check(executor == 'in-process', 'its executor is `in-process`', f'its executor is `{executor}`')
        rec.check(json.loads(tags) == ['dast'] and untagged == 'false', 'its tags are `dast` and it takes no untagged job',
                  f'its tags are {tags}, untagged jobs: {untagged}')
        rec.check('ZAP' in announced, f"it announces ZAP {announced.get('ZAP', '')}".rstrip(),
                  f'it announces {sorted(announced)}, not ZAP')
        rec.check(online == 'online', 'it is online (a contact in the last 60 seconds)', 'it is not online')
        plain = rows.get(RUNNER_NAME)
        if plain:
            rec.check(json.loads(plain[2]) == [] and plain[3] == 'true' and 'ZAP' not in json.loads(plain[5] or '{}'),
                      f'`{RUNNER_NAME}` keeps no tag, takes untagged jobs and does not announce ZAP',
                      f'`{RUNNER_NAME}`: tags {plain[2]}, untagged {plain[3]}, scanners {plain[5]}')
        settings = dict((row[0], row[1]) for row in self.dashboard_rows(
            "SELECT key, coalesce(value, '') FROM system_setting WHERE key IN "
            "('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_SCANNERS') ORDER BY key") if len(row) >= 2)
        scanners_now = [name.strip() for name in settings.get('MANUAL_SCAN_SCANNERS', '').split(',') if name.strip()]
        rec.note(f"settings rows: MANUAL_SCAN_ENABLED={settings.get('MANUAL_SCAN_ENABLED', '(none)')}, "
                 f"MANUAL_SCAN_SCANNERS={settings.get('MANUAL_SCAN_SCANNERS', '(none)')}")
        expected = list(BOX_SCANNER_LIST) + ['ZAP']
        rec.check(settings.get('MANUAL_SCAN_ENABLED', '').lower() == 'true' and scanners_now == expected,
                  'Run scan is on and `runner-dast-init` appended ZAP to the list `runner-init` wrote',
                  f'expected MANUAL_SCAN_SCANNERS {",".join(expected)} with scans on')
        audit = self.dashboard_rows("SELECT count(*) FROM audit_log WHERE action = 'settings_update' "
                                    "AND detail LIKE '%--add-scans%'")
        rec.check(audit == [['1']], 'one `settings_update` audit row names `--add-scans`',
                  f'audit rows that name `--add-scans`: {audit}')
        self.facts['dast_runner_online'] = online == 'online'

    def step_dast_host_and_definition(self, rec):
        browser = self.state.get('browser')
        if browser is None or not self.state.get('admin_password'):
            raise StepSkip('skipped: not signed in')
        if not self.state.get('project_name'):
            raise StepSkip('skipped: no Project was made')
        if not self.facts.get('dast_runner_online'):
            raise StepSkip('skipped: the DAST runner is not online')
        ids = self.dashboard_rows(f"SELECT p.id, p.prod_type_id FROM n_product p WHERE p.name = "
                                  f"{sql_literal(self.state['project_name'])}")
        if not rec.check(len(ids) == 1 and ids[0][1].isdigit(), f'the Project has id {ids[0][0] if ids else "?"} '
                         f'in the Product {ids[0][1] if ids else "?"}', f'the Project was not found once: {ids}'):
            return
        project_id, product_id = int(ids[0][0]), int(ids[0][1])
        base = self.dashboard_url
        target = f'http://{DAST_TARGET_HOST}:{DAST_TARGET_PORT}/'
        with localhost_names_resolve_to_loopback():
            page = browser.get(f'{base}/product/{product_id}/dast-routing?tab=hosts')
            csrf = find_csrf_token(page.text)
            if not rec.check(page.status == 200 and bool(csrf), "the Product's DAST routing page (Hosts) loads",
                             f'the DAST routing page answered {page.status}'):
                return
            listed = browser.post(f'{base}/product/{product_id}/dast-routing/hosts', [
                ('csrf_token', csrf), ('host', DAST_TARGET_HOST), ('port', str(DAST_TARGET_PORT)), ('http', 'on'),
                ('note', 'acceptance test equipment')])
            if listed.status in (302, 303):
                rec.note(f'`{DAST_TARGET_HOST}` port {DAST_TARGET_PORT}, http and https, passive only, listed for the '
                         f'Product (id {product_id})')
            else:
                rec.fail(f'listing the host answered {listed.status}: {" | ".join(page_messages(listed.text))}')
            url = f'{base}/config/products/{project_id}/environments'
            page = browser.get(url)
            csrf = find_csrf_token(page.text) or csrf
            made = browser.post(url, [('csrf_token', csrf), ('action', 'create'), ('name', DAST_ENVIRONMENT),
                                      ('type', 'ci_cd'), ('status', 'active'), ('description', ''),
                                      ('source_code_management_uri', '')])
            rec.check(made.status in (302, 303), f'the Environment `{DAST_ENVIRONMENT}` was created (no repository)',
                      f'creating the Environment answered {made.status}')
            rows = self.dashboard_rows(f'SELECT id FROM n_environment WHERE product_id = {project_id} '
                                       f'AND name = {sql_literal(DAST_ENVIRONMENT)}')
            if not rec.check(len(rows) == 1, f'stored (id {rows[0][0] if rows else "?"})',
                             f'the Environment was not found once: {rows}'):
                return
            environment_id = int(rows[0][0])
            form_url = f'{base}/project/{project_id}/scan-definitions/new?scanner=ZAP'
            page = browser.get(form_url)
            csrf = find_csrf_token(page.text) or csrf
            if not rec.check(page.status == 200, 'the new ZAP definition form loads',
                             f'the ZAP definition form answered {page.status}'):
                return
            saved = browser.post(form_url, [
                ('csrf_token', csrf), ('scanner', 'ZAP'), ('name', DAST_DEFINITION),
                ('environment_id', str(environment_id)), ('enabled', 'on'), ('opt_target_url', target),
                ('opt_mode', 'passive')])
            if not rec.check(saved.status in (302, 303), f'the ZAP definition `{DAST_DEFINITION}` was saved: target '
                                                         f'{target}, passive, Environment `{DAST_ENVIRONMENT}`',
                             f'saving the definition answered {saved.status}: '
                             f'{" | ".join(page_messages(saved.text))}'):
                return
        rows = self.dashboard_rows(
            "SELECT id, scanner, enabled::text, coalesce(options::jsonb ->> 'mode', ''), "
            f"coalesce(options::jsonb ->> 'target_url', '') FROM scan_definition WHERE project_id = {project_id} "
            f'AND name = {sql_literal(DAST_DEFINITION)} AND deleted_at IS NULL')
        if rec.check(len(rows) == 1 and rows[0][1:] == ['ZAP', 'true', 'passive', target],
                     f'stored: ZAP, enabled, passive, {target} (id {rows[0][0] if rows else "?"})',
                     f'the stored definition is {rows}'):
            self.state['dast_definition_id'] = int(rows[0][0])
            self.state['dast_environment_id'] = environment_id

    def step_scan_zap(self, rec):
        browser, definition_id = self.state.get('browser'), self.state.get('dast_definition_id')
        if browser is None or not definition_id:
            raise StepSkip('skipped: no ZAP definition')
        base = self.dashboard_url
        with localhost_names_resolve_to_loopback():
            page = browser.get(f'{base}/scans/dast/run?definition_id={definition_id}')
            form = next((f for f in parse_forms(page.text).forms
                         if f['method'] == 'post' and f['action'].rstrip('/').endswith('/scans/dast/run')), None)
            if not rec.check(page.status == 200 and form is not None, 'the DAST Run scan page loads with its form',
                             f'the DAST Run scan page answered {page.status}, form found: {form is not None}'):
                return
            started_wall = utc_now()
            answer = browser.post(base + '/scans/dast/run', list(form['fields']))
            job_id = job_id_from_location(answer.location) if answer.status in (302, 303) else None
            if job_id is None:
                shown = browser.follow(answer)
                rec.fail(f'the DAST scan was not queued (answer {answer.status}): '
                         f'{self.store.scrub(" | ".join(page_messages(shown.text))) or "no message on the page"}')
                return
        rec.note(f'scan #{job_id} queued from the DAST Run scan page (definition `{DAST_DEFINITION}`, no override)')
        self.dast_runner_container_id()
        deadline = self.clock() + self.args.scan_timeout
        status = ''
        while True:
            self.sample_dast_runner_memory()
            rows = self.dashboard_rows(
                "SELECT j.status, coalesce(j.runner_state, ''), coalesce(j.runner_failure_reason, ''), "
                "coalesce(r.name, ''), coalesce(round(extract(epoch FROM (j.finished_at - j.created_at)))::text, '') "
                f'FROM manual_scan_job j LEFT JOIN scan_runner r ON r.id = j.runner_id WHERE j.id = {int(job_id)}')
            status = rows[0][0] if rows else ''
            if status in JOB_TERMINAL or self.clock() >= deadline:
                break
            self.sleep(5)
        waited = (utc_now() - started_wall).total_seconds()
        if not rows:
            rec.fail(f'scan #{job_id} is not in the database')
            return
        _, runner_state, failure, runner_name, seconds = rows[0]
        rec.note(f'scan #{job_id}: status `{status}`, runner state `{runner_state}`'
                 + (f', runner failure `{failure}`' if failure else '')
                 + (f', {seconds} s from queued to finished' if seconds else '') + f' (seen after {waited:.0f} s)')
        rec.check(status == 'succeeded', f'scan #{job_id} ended `succeeded`',
                  f'scan #{job_id} ended `{status}`' if status in JOB_TERMINAL
                  else f'scan #{job_id} did not end within {self.args.scan_timeout} s (status `{status}`)')
        rec.check(runner_name == DAST_RUNNER_NAME, f'it ran on `{DAST_RUNNER_NAME}`',
                  f'it ran on `{runner_name or "(no runner)"}`, expected `{DAST_RUNNER_NAME}`')
        for task in self.dashboard_rows(
                "SELECT scanner, status, coalesce(exit_code::text, ''), "
                "regexp_replace(left(coalesce(error, ''), 200), '[|\\n\\r]', ' ', 'g') "
                f'FROM manual_scan_task WHERE job_id = {int(job_id)} ORDER BY id'):
            task_scanner, task_status, exit_code, error = (task + ['', '', '', ''])[:4]
            rec.check(task_status == 'succeeded', f'task {task_scanner}: `{task_status}`, exit code {exit_code or "-"}',
                      f'task {task_scanner}: `{task_status}`, exit code {exit_code or "-"}: '
                      f'{self.store.scrub(error)}')
        reports = self.dashboard_rows(
            "SELECT r.report_kind, r.status FROM manual_scan_report r WHERE r.job_id = "
            f'{int(job_id)} ORDER BY r.id')
        rec.note('reports received: ' + (', '.join(f'{kind} ({state})' for kind, state, *_ in reports) or 'none'))
        self.state['dast_scan'] = {'job': job_id, 'status': status, 'seconds': seconds}

    def step_dast_findings(self, rec):
        environment_id = self.state.get('dast_environment_id')
        if not environment_id:
            raise StepSkip('skipped: no DAST Environment')
        counts = self.findings_by_type(environment_id)
        found = counts.get(DAST_TOOL_NAME, 0)
        rec.check(found > 0, f'{found} finding(s) of `{DAST_TOOL_NAME}` on the Environment `{DAST_ENVIRONMENT}`',
                  f'no finding of `{DAST_TOOL_NAME}` on the Environment (by scanner: {counts})')
        self.facts['dast_findings'] = found
        titles = self.dashboard_rows(
            "SELECT regexp_replace(left(f.title, 120), '[|\\n\\r]', ' ', 'g'), count(*) FROM n_finding f "
            f'JOIN n_test t ON t.id = f.test_id WHERE t.environment_id = {int(environment_id)} GROUP BY 1 ORDER BY 1')
        rec.note('ZAP findings by title: ' + (', '.join(f'{row[0]} ({row[1]})' for row in titles if len(row) == 2)
                                              or 'none'))
        total = self.dashboard_rows('SELECT count(*) FROM n_finding')
        if total and total[0] and total[0][0].isdigit():
            # The later checks (restart, restore) compare against every finding.
            self.state['findings_expected'] = int(total[0][0])

    def step_dast_runner_log_clean(self, rec):
        if not self.facts.get('dast_up_ok'):
            raise StepSkip('skipped: the dast profile did not come up')
        text = self.logs(self.c1, DAST_RUNNER_SERVICE, timestamps=False, profiles=DAST_PROFILE)
        summary = runner_log_summary(text)
        lines = len([line for line in text.splitlines() if line.strip()])
        rec.check(not summary['errors'], f'DAST runner log ({lines} lines): no error line',
                  f'DAST runner log: {len(summary["errors"])} error line(s), the first: '
                  f'{self.store.scrub(summary["errors"][0])[:240] if summary["errors"] else ""}')
        rec.note(f'warning lines: {len(summary["warnings"])}'
                 + (f'; the first: {self.store.scrub(summary["warnings"][0])[:240]}' if summary['warnings'] else ''))
        old = [line for line in text.splitlines() if ZAP_OLD_RELEASE.search(line)]
        self.facts['zap_old_release_lines'] = len(old)
        rec.note(f'ZAP\'s "over a year old" line: {len(old)} time(s) in the DAST runner\'s log'
                 + (f'; the first: {self.store.scrub(old[0].strip())[:200]}' if old else ''))
        if self.dast_target:
            served = target_requests(self.docker('logs', self.dast_target).stdout)
            total = sum(served.values())
            rec.check(total > 0, f'the target answered {total} request(s): '
                      + ', '.join(f'{m} {p} {s} x{n}' for (m, p, s), n in sorted(served.items())),
                      'the target answered no request')
            self.facts['dast_target_requests'] = total
        if self.facts.get('dast_runner_peak_memory'):
            rec.note(f"the DAST runner's highest memory reading while the scan ran: "
                     f"{human_bytes(self.facts['dast_runner_peak_memory'])} (docker stats, sampled every 5 s)")

    def step_dast_no_secret(self, rec):
        if not self.facts.get('dast_up_ok'):
            raise StepSkip('skipped: the dast profile did not come up')
        token = self.dc(self.c1, 'exec', '-T', DAST_RUNNER_SERVICE, 'cat', DAST_TOKEN_PATH, profiles=DAST_PROFILE,
                        secret_output=True, timeout=60)
        if rec.check(token.returncode == 0 and bool(token.stdout.strip()), 'the DAST runner\'s token is tracked too '
                     '(read from its token file, held in memory only)', self.describe(token, 'read the token file')):
            self.store.add(token.stdout)
        config = self.dc(self.c1, 'config', profiles=DAST_PROFILE, timeout=120)
        texts = {'`docker compose --profile dast config`': (config.stdout or '') + (config.stderr or '')}
        self.inspect_project(self.c1.project)
        texts[f'`docker inspect` of {len(self.container_ids(self.c1.project))} container(s)'] = self.last_inspect_text
        logs = self.dc(self.c1, 'logs', '--no-color', profiles=DAST_PROFILE, timeout=300)
        texts['the logs of every service'] = (logs.stdout or '') + (logs.stderr or '')
        if self.dast_target:
            inspect = self.docker('inspect', self.dast_target, secret_output=True)
            texts['`docker inspect` of the target'] = inspect.stdout or ''
            target_logs = self.docker('logs', self.dast_target)
            texts["the target's log"] = (target_logs.stdout or '') + (target_logs.stderr or '')
        rec.note(f'{len(self.store)} secret value(s) are tracked')
        for label, text in texts.items():
            hits = self.store.count_in(text)
            rec.check(hits == 0, f'secret values in {label}: 0', f'secret values in {label}: {hits}')

    def step_dast_equipment_removed(self, rec):
        if self.dast_target:
            removed = self.docker('rm', '-f', '-v', self.dast_target)
            rec.check(removed.returncode == 0, f'`docker rm -f` of `{self.dast_target}` exited 0',
                      self.describe(removed, 'docker rm'))
            left = self.docker('ps', '-a', '-q', '--filter', f'label={DAST_TARGET_LABEL}={self.c1.project}')
            if rec.check(left.returncode == 0 and not left.stdout.strip(), 'no target container is left',
                         f'a target container is left: {left.stdout.strip()}'):
                self.dast_target = None
        if not self.state.get('dast_profile_started'):
            rec.note('the dast profile was not started: no profile container to remove')
            return
        result = self.dc(self.c1, 'rm', '--stop', '--force', *DAST_PROFILE_SERVICES, profiles=DAST_PROFILE,
                         timeout=300)
        rec.check(result.returncode == 0, "`--profile dast rm --stop --force` of the profile's services exited 0",
                  self.describe(result, 'rm'))
        left = [((c.get('Config') or {}).get('Labels') or {}).get(COMPOSE_SERVICE_LABEL)
                for c in self.inspect_project(self.c1.project)]
        stray = sorted(name for name in left if name in DAST_PROFILE_SERVICES)
        rec.check(not stray, 'no container of the profile is left; its volumes and the runner row stay until `down -v`',
                  f'containers of the profile are left: {stray}')
        self.state['dast_runner_cid'] = None

    def step_sign_in_after_restart(self, rec):
        self._sign_in_again(rec, self.c1, 'after down and up')

    def step_sign_in_after_restore(self, rec):
        self._sign_in_again(rec, self.c2, 'in the restored installation')

    def _sign_in_again(self, rec, compose, where):
        password = self.state.get('admin_password')
        if not password:
            raise StepSkip('skipped: the first sign-in did not run')
        with localhost_names_resolve_to_loopback():
            self._sign_in(rec, Browser(), 'admin', password)
        expected = self.state.get('findings_expected')
        if expected is not None:
            rows = self.psql(compose, 'SELECT count(*) FROM n_finding', db='dashboard')
            rec.check(rows == [[str(expected)]], f'the {expected} imported finding(s) are present {where}',
                      f'finding count {where}: {rows}, expected {expected}')

    # ---- measurements, persistence, backup, removal -------------------------------------------------------------

    # ---- threat intelligence (--with-threat-intel) -----------------------------------------------------------

    def step_intel_watch(self, rec):
        image = self.facts.get('image')
        if not image:
            raise StepSkip('skipped: the application image is not known (the config step did not read it)')
        project = self.c1.project
        self.touched.add(project)
        created = self.dc(self.c1, 'create', timeout=900)
        if not rec.check(created.returncode == 0, '`compose create` made the containers and networks, started nothing',
                         self.describe(created, 'create')):
            return
        listed = self.docker('network', 'ls', '-q', '--filter', f'label={COMPOSE_PROJECT_LABEL}={project}')
        ids = listed.stdout.split() if listed.returncode == 0 else []
        inspected = self.docker('network', 'inspect', *ids, '--format',
                                '{{.Id}}|{{range .IPAM.Config}}{{.Subnet}}{{end}}') if ids else listed
        bridges = [f'br-{net[:12]}={subnet}' for net, _, subnet in
                   (line.strip().partition('|') for line in inspected.stdout.splitlines()) if net and subnet]
        if not rec.check(inspected.returncode == 0 and len(bridges) >= 2,
                         f'{len(bridges)} bridge network(s) of the installation: {", ".join(bridges)}',
                         f'the bridges of {project} could not be read'):
            return
        name = f'{project}-egress-watch'
        create = self.docker(
            'create', '--name', name, '--label', f'{WATCH_LABEL}={project}', '--network', 'host', '--user', '0',
            '--cap-drop', 'ALL', '--cap-add', 'NET_RAW', '--security-opt', 'no-new-privileges:true',
            '--memory', '256m', '--pids-limit', '64', '--entrypoint', 'python3', image, '-u', '/' + WATCH_PATH,
            *bridges)
        if create.returncode != 0:
            raise CommandFailed(create)
        self.watcher = name
        copied = self.docker('cp', '-', f'{name}:/', input_bytes=watch_archive())
        if copied.returncode != 0:
            raise CommandFailed(copied)
        started = self.docker('start', name)
        if started.returncode != 0:
            raise CommandFailed(started)
        deadline = self.clock() + 60
        while True:
            logs = self.docker('logs', name)
            ready = parse_watch_log(logs.stdout)[0]
            if ready is not None or self.clock() >= deadline:
                break
            self.sleep(1)
        if rec.check(ready is not None, 'the watcher listens',
                     'the watcher did not report ready within 60 s: '
                     + ' | '.join(tail_lines((logs.stdout or '') + '\n' + (logs.stderr or ''), 6))):
            self.facts['watching'] = True
        rec.note(f'container `{name}`: the application image, host network, NET_RAW alone, bound to the bridges above')

    def watch_log(self):
        logs = self.docker('logs', self.watcher)
        if logs.returncode != 0:
            raise CommandFailed(logs)
        return parse_watch_log(logs.stdout)

    def service_addresses(self):
        """{address on an installation network: service} of the containers that are running."""
        found = {}
        for container in self.inspect_project(self.c1.project):
            labels = (container.get('Config') or {}).get('Labels') or {}
            for network in ((container.get('NetworkSettings') or {}).get('Networks') or {}).values():
                if network.get('IPAddress'):
                    found[network['IPAddress']] = labels.get(COMPOSE_SERVICE_LABEL, '?')
        return found

    def intel_rows(self):
        """(ingest log rows, job runs) as the database holds them now; times in seconds since the epoch (UTC)."""
        loads = [{'source': r[0], 'records': int(r[1]), 'mode': r[2], 't': float(r[3])} for r in self.dashboard_rows(
            'SELECT source, record_count, mode, extract(epoch FROM created_at) FROM n_vuln_intel_ingest_log '
            'ORDER BY id') if len(r) >= 4]
        runs = {}
        for r in self.dashboard_rows(
                'SELECT job_name, status, extract(epoch FROM started_at), '
                "coalesce(extract(epoch FROM finished_at), 0), replace(coalesce(error, ''), chr(10), ' ') "
                f"FROM scheduled_job_run WHERE job_name IN ('{INTEL_EPSS_KEV_STEP}', '{INTEL_ADVISORY_STEP}') "
                'ORDER BY started_at, id'):
            if len(r) >= 5:
                runs[r[0]] = {'status': r[1], 'started': float(r[2]), 'finished': float(r[3]),
                              'note': '|'.join(r[4:])[:300]}
        return loads, runs

    def intel_settings(self):
        keys = ', '.join(sql_literal(k) for k in (INTEL_DECISION_KEY,) + INTEL_SWITCHES)
        return dict((r[0], r[1]) for r in self.dashboard_rows(
            f"SELECT key, coalesce(value, '') FROM system_setting WHERE key IN ({keys}) ORDER BY key") if len(r) >= 2)

    def database_sizes(self):
        """(bytes of the `dashboard` database, bytes of the whole PostgreSQL volume, write-ahead log included)."""
        database = int(self.dashboard_rows("SELECT pg_database_size('dashboard')")[0][0])
        result = self.dc(self.c1, 'exec', '-T', 'postgres', 'du', '-sb', '/var/lib/postgresql', timeout=300)
        sizes = parse_du(result.stdout) if result.returncode == 0 else {}
        return database, sum(sizes.values()) if sizes else 0

    def web_workers(self):
        result = self.dc(self.c1, 'exec', '-T', 'web', 'python3', '-c', INTEL_WORKERS_PROBE, timeout=120)
        if result.returncode != 0:
            raise CommandFailed(result)
        probe = json.loads(result.stdout.strip().splitlines()[-1])
        container = self.service_container(self.c1.project, 'web') or {}
        state = container.get('State') or {}
        probe['restarts'] = container.get('RestartCount', 0)
        probe['oom_killed'] = bool(state.get('OOMKilled'))
        probe['started_at'] = state.get('StartedAt', '')
        return probe

    def step_intel_question(self, rec):
        browser = self.state.get('browser')
        if browser is None:
            raise StepSkip('skipped: not signed in')
        with localhost_names_resolve_to_loopback():
            page = browser.get(self.dashboard_url + '/')
        mode, hosts, _ = intel_card(page.text)
        if not rec.check(page.status == 200 and mode == 'ask', 'the Projects page carries the question',
                         f'GET / answered {page.status}; card: {mode or "none"}'):
            return
        rec.check(sorted(hosts) == sorted(THREAT_HOSTS), f'it names the three hosts: {", ".join(hosts)}',
                  f'it names {hosts}, expected {list(THREAT_HOSTS)}')
        choices = [form for form in parse_forms(page.text).forms if 'threat-intel' in form['action']]
        rec.check(len(choices) == 1 and 'value="on"' in page.text and 'value="off"' in page.text,
                  'it has the two buttons in one POST form', 'the form with the two buttons was not found')
        if choices:
            self.state['intel_form'] = {'action': choices[0]['action'], 'fields': dict(choices[0]['fields'])}

    def step_intel_no_request_before(self, rec):
        if not self.watcher or not self.facts.get('watching'):
            raise StepSkip('skipped: the watcher is not listening')
        ready, events, stats = self.watch_log()
        services = self.service_addresses()
        self.state['intel_services'] = services
        self.state['intel_before_events'] = len(events)
        window = time.time() - ready['t']
        rec.note(f'watched for {window:.0f} s, from before the first start of any container; kernel counts: {stats}')
        bad = other_hosts(events, services)
        rec.check(not bad, 'web and scheduler sent nothing to another host: no connection, no datagram, no DNS query',
                  f'web or scheduler sent to other hosts: {bad}')
        asked = sorted({e['name'] for e in events if e.get('name') in THREAT_HOSTS})
        rec.check(not asked, 'no container asked for or connected to a threat data host', f'asked for: {asked}')
        for service, what in sorted(describe_events(events, services).items()):
            if service not in APP_SERVICES:
                rec.note(f'for information, {service} sent to other hosts: '
                         + ', '.join(f'{k} x{v}' for k, v in sorted(what.items())[:20]))
        loads, runs = self.intel_rows()
        rec.check(not loads and not runs, 'no ingest log row and no run of either download step',
                  f'{len(loads)} ingest log row(s), job run(s): {sorted(runs)}')
        settings = self.intel_settings()
        rec.check(INTEL_DECISION_KEY not in settings, 'no decision is stored', f'a decision is stored: {settings}')
        rec.note('switches: ' + (', '.join(f'{k}={settings.get(k, "(no row)")}' for k in INTEL_SWITCHES)))
        rec.note('not seen by this method: traffic of a container without a network, a lookup Docker answers itself or '
                 'forwards from the host, anything outside the watched window (the nightly jobs did not fire unless '
                 'the window crossed them)')

    def step_intel_turn_on(self, rec):
        browser, form = self.state.get('browser'), self.state.get('intel_form')
        if browser is None or not form:
            raise StepSkip('skipped: the question was not shown')
        before = {'database': self.database_sizes(), 'workers': self.web_workers()}
        self.state['intel_before'] = before
        samples = int((2 * self.args.intel_timeout + 600) * 2)
        self.sampler = self.runner.start(self.c1.args('exec', '-T', 'web', 'sh', '-c', INTEL_SAMPLER, 'sampler',
                                                      samples), env=self.env, cwd=str(ROOT))
        self.sleep(3)                                   # a baseline before the answer
        with localhost_names_resolve_to_loopback():
            self.state['intel_t0'] = time.time()
            answered = browser.post(urllib.parse.urljoin(self.dashboard_url + '/', form['action']),
                                    dict(form['fields'], choice='on'))
            seconds = time.time() - self.state['intel_t0']
            page = browser.follow(answered)
        mode, _, statuses = intel_card(page.text)
        rec.check(answered.status in (302, 303), f'the answer was accepted in {seconds:.2f} s (302)',
                  f'the POST answered {answered.status}: {page_messages(page.text)}')
        rec.note(f'the page it returns to: card `{mode or "none"}`, statuses {statuses or "none"}')
        settings = self.intel_settings()
        good = settings.get(INTEL_DECISION_KEY) == 'on' and all(
            settings.get(k, '').lower() == 'true' for k in INTEL_SWITCHES)
        if rec.check(good, 'the decision `on` is stored and both switches are on', f'stored: {settings}'):
            self.facts['intel_on'] = True

    def poll_pages(self):
        """One request of each kind while a download runs: what answered, and how fast."""
        polls = self.state.setdefault('intel_polls', [])
        began = self.clock()
        status, _, _ = self.http.request('GET', self.ready_url, timeout=20)
        polls.append(('/ready', status, self.clock() - began))
        browser = self.state.get('browser')
        began = self.clock()
        with localhost_names_resolve_to_loopback():
            page = browser.get(self.dashboard_url + '/')
        polls.append(('/', page.status, self.clock() - began))
        _, _, statuses = intel_card(page.text)
        if statuses:
            seen = self.state.setdefault('intel_statuses', [])
            if not seen or seen[-1] != statuses:
                seen.append(statuses)

    def wait_for_step(self, job):
        """Poll until the newest run of `job` has ended, at most `--intel-timeout` after the answer."""
        deadline = self.clock() + self.args.intel_timeout
        while True:
            self.poll_pages()
            loads, runs = self.intel_rows()
            run = runs.get(job)
            if run and run['status'] != INTEL_RUNNING:
                return loads, run
            if self.clock() >= deadline:
                return loads, run
            self.sleep(2)

    def _check_step(self, rec, job, sources, fact, label):
        self.need('intel_on', 'the downloads were not turned on')
        t0 = self.state['intel_t0']
        loads, run = self.wait_for_step(job)
        if not rec.check(bool(run) and run['status'] != INTEL_RUNNING, f'the `{job}` run ended',
                         f'no ended `{job}` run within {self.args.intel_timeout} s ({run or "no run"})'):
            return
        rec.check(run['status'] in INTEL_OK, f'its status is `{run["status"]}`',
                  f'its status is `{run["status"]}`: {run["note"]}')
        for source in sources:
            mine = [row for row in loads if row['source'] == source]
            if not rec.check(bool(mine) and sum(r['records'] for r in mine) > 0,
                             f'{source}: {sum(r["records"] for r in mine)} record(s) in {len(mine)} load(s), the last '
                             f'{max((r["t"] for r in mine), default=t0) - t0:.0f} s after the answer',
                             f'{source}: nothing loaded'):
                continue
            self.facts[f'intel_{source}_records'] = sum(r['records'] for r in mine)
            self.facts[f'intel_{source}_seconds'] = max(r['t'] for r in mine) - t0
        self.facts[fact] = run['finished'] - t0
        rec.note(f'{label}: the run started {run["started"] - t0:.1f} s after the answer and ended '
                 f'{run["finished"] - t0:.1f} s after it')

    def step_intel_epss_kev(self, rec):
        self._check_step(rec, INTEL_EPSS_KEV_STEP, ('epss', 'kev'), 'intel_epss_kev_seconds', 'EPSS and KEV')

    def step_intel_advisories(self, rec):
        self._check_step(rec, INTEL_ADVISORY_STEP, ('advisory',), 'intel_advisory_seconds', 'advisories')

    def step_intel_pages(self, rec):
        self.need('intel_on', 'the downloads were not turned on')
        polls = self.state.get('intel_polls') or []
        if not rec.check(bool(polls), 'the pages were asked for during the download', 'no page was asked for'):
            return
        for path in ('/ready', '/'):
            mine = [p for p in polls if p[0] == path]
            bad = [p for p in mine if p[1] != 200]
            slowest = max(p[2] for p in mine)
            self.facts['intel_page_ready' if path == '/ready' else 'intel_page_projects'] = (len(mine), len(bad), slowest)
            rec.check(not bad, f'`{path}`: {len(mine)} request(s), all 200, slowest {slowest:.2f} s',
                      f'`{path}`: {len(bad)} of {len(mine)} not 200 ({sorted({str(p[1]) for p in bad})}), '
                      f'slowest {slowest:.2f} s')
        for statuses in self.state.get('intel_statuses') or []:
            rec.note('card statuses seen: ' + ', '.join(f'{k}={v}' for k, v in sorted(statuses.items())))

    def stop_sampler(self):
        if self.sampler is None:
            return None
        self.dc(self.c1, 'exec', '-T', 'web', 'touch', INTEL_STOP_FILE, timeout=60)
        result = self.sampler.result(timeout=60)
        self.sampler = None
        return result

    def step_intel_footprint(self, rec):
        self.need('intel_on', 'the downloads were not turned on')
        self.sleep(30)                                  # the sweeps after the advisories still run in this process
        result = self.stop_sampler()
        samples = parse_samples(result.stdout if result else '')
        rec.check(samples['samples'] > 0 and samples['kernel_peak'] > 0, f'{samples["samples"]} samples taken in web',
                  self.describe(result, 'sampler') if result else 'the sampler did not run')
        after = self.web_workers()
        before = self.state['intel_before']['workers']
        first = samples.get('first') or {}
        self.facts['intel_memory'] = {
            'peak_before': before['peak'], 'peak': max(samples['kernel_peak'], after['peak']),
            'current_start': first.get('current', 0), 'current_max': samples['current'],
            'anon_start': first.get('anon', 0), 'anon_max': samples['anon'],
            'anon_end': (samples.get('last') or {}).get('anon', 0)}
        self.facts['intel_tmp_max'] = samples['tmp']
        rec.note(f'web cgroup memory.peak (page cache and /tmp included, since the container started): '
                 f'{human_bytes(before["peak"])} before the answer, {human_bytes(max(samples["kernel_peak"], after["peak"]))} after')
        rec.note(f'highest samples: memory.current {human_bytes(samples["current"])} '
                 f'(at the start {human_bytes(first.get("current", 0))}), anonymous memory {human_bytes(samples["anon"])} '
                 f'(at the start {human_bytes(first.get("anon", 0))}), shmem {human_bytes(samples["shmem"])}, '
                 f'page cache and shmem {human_bytes(samples["file"])}')
        rec.note(f'anonymous memory was highest {samples["anon_at"] - self.state["intel_t0"]:.0f} s after the answer (the '
                 f'EPSS load ended at {self.facts.get("intel_epss_seconds", 0):.0f} s, the advisories at '
                 f'{self.facts.get("intel_advisory_seconds", 0):.0f} s); 30 s after the download it was '
                 f'{human_bytes(self.facts["intel_memory"]["anon_end"])}')
        rec.note(f'/tmp, highest sample of bytes used: {human_bytes(samples["tmp"])} of the 1 GiB tmpfs')
        rec.check(samples['tmp'] < 1024 ** 3 * 0.9, '/tmp stayed below 90 % of its size', '/tmp came close to full')
        old = {p['pid'] for p in before['processes']}
        new = {p['pid'] for p in after['processes']}
        worker_peak = max((p['hwm'] for p in after['processes']), default=0)
        self.facts['intel_worker_peak'] = worker_peak
        rec.note('gunicorn processes, peak resident size before -> after: ' + ', '.join(
            f"{p['pid']}: "
            f"{human_bytes(next((q['hwm'] for q in before['processes'] if q['pid'] == p['pid']), 0))} -> "
            f"{human_bytes(p['hwm'])}" for p in sorted(after['processes'], key=lambda p: p['pid'])))
        rec.check(old == new and bool(old), f'the same {len(new)} gunicorn processes as before the answer',
                  f'web processes changed: gone {sorted(old - new)}, new {sorted(new - old)}')
        rec.check(after['restarts'] == before['restarts'] and after['started_at'] == before['started_at']
                  and not after['oom_killed'] and after['oom_kill'] == before['oom_kill'],
                  f'web not restarted (RestartCount {after["restarts"]}), no out-of-memory kill',
                  f'web restarts {before["restarts"]} -> {after["restarts"]}, OOMKilled {after["oom_killed"]}, '
                  f'oom_kill {before["oom_kill"]} -> {after["oom_kill"]}')
        self._check_logs(rec, self.c1, 'after the download,')
        database, volume = self.database_sizes()
        was_database, was_volume = self.state['intel_before']['database']
        self.facts['intel_database'] = (was_database, database)
        self.facts['intel_volume'] = (was_volume, volume)
        rec.note(f'database `dashboard`: {human_bytes(was_database)} -> {human_bytes(database)} '
                 f'(+{human_bytes(database - was_database)}); PostgreSQL volume with its write-ahead log: '
                 f'{human_bytes(was_volume)} -> {human_bytes(volume)}')
        tables = self.dashboard_rows('SELECT relname, pg_total_relation_size(relid) FROM pg_stat_user_tables '
                                     'ORDER BY 2 DESC LIMIT 5')
        rec.note('largest tables: ' + ', '.join(f'{r[0]} {human_bytes(int(r[1]))}' for r in tables if len(r) >= 2))

    def step_intel_after(self, rec):
        self.need('intel_on', 'the downloads were not turned on')
        browser = self.state['browser']
        with localhost_names_resolve_to_loopback():
            page = browser.get(self.dashboard_url + '/')
        mode, _, statuses = intel_card(page.text)
        rec.check(page.status == 200 and not mode, 'the card is gone from the Projects page',
                  f'GET / answered {page.status}; card `{mode}` {statuses}')
        counts = self.dashboard_rows(
            'SELECT (SELECT count(*) FROM n_vuln_intel WHERE epss_score IS NOT NULL), '
            '(SELECT count(*) FROM n_vuln_intel WHERE kev_listed), (SELECT count(*) FROM n_advisory_intel), '
            '(SELECT count(*) FROM n_finding f JOIN n_vuln_intel v ON v.cve = f.cve WHERE v.epss_score > 0), '
            '(SELECT count(*) FROM n_finding), '
            '(SELECT count(*) FROM n_finding WHERE extract(epoch FROM intel_scored_at) >= '
            f'{int(self.state["intel_t0"])})')[0]
        epss, kev, advisories, scored, findings, rescored = (int(v) for v in counts[:6])
        rec.note(f'stored: {epss} CVE(s) with an EPSS score, {kev} on KEV, {advisories} advisory mapping(s)')
        rec.check(scored > 0 and rescored > 0,
                  f'{scored} of {findings} finding(s) have a CVE with an EPSS score; {rescored} scored again since the '
                  f'answer', f'{scored} of {findings} finding(s) have a scored CVE, {rescored} scored again')
        # What a person sees, without waiting for the night: the finding page reads the live intel row.
        first = self.dashboard_rows('SELECT f.id FROM n_finding f JOIN n_vuln_intel v ON v.cve = f.cve '
                                    'WHERE v.epss_score >= 0.001 ORDER BY f.id LIMIT 1')
        if rec.check(bool(first), 'one of them has a score the page can show', 'none has a score of 0.1 % or more'):
            with localhost_names_resolve_to_loopback():
                page = browser.get(f'{self.dashboard_url}/finding/{int(first[0][0])}')
            shown = re.search(r'>\s*EPSS (\d+\.\d)%\s*<', page.text)
            rec.check(page.status == 200 and bool(shown),
                      f'the page of finding {first[0][0]} shows `EPSS {shown.group(1) if shown else ""}%`',
                      f'the page of finding {first[0][0]} answered {page.status} and shows no EPSS score')
        _, events, stats = self.watch_log()
        later = events[self.state.get('intel_before_events', 0):]
        services = self.service_addresses()
        services = dict(self.state.get('intel_services') or {}, **services)
        for service, what in sorted(describe_events(later, services).items()):
            rec.note(f'after the answer, {service}: ' + ', '.join(f'{k} x{v}' for k, v in sorted(what.items())[:20]))
        asked = {e['name'] for e in later if e['kind'] == 'tls' and services.get(e['src']) == 'web'}
        rec.check(set(THREAT_HOSTS) <= asked, 'web connected to each of the three hosts',
                  f'web connected to {sorted(asked)}')
        bad = other_hosts(later, services, allowed=THREAT_HOSTS)
        rec.check(not bad, 'web and scheduler sent nothing else to another host', f'also sent: {bad}')
        rec.check(bool(stats) and not stats.get('dropped'), f'the watcher dropped no packet ({stats})',
                  f'the watcher dropped packets, so a connection may be missing: {stats}')

    def step_intel_watch_removed(self, rec):
        if not self.watcher:
            raise StepSkip('skipped: no watcher was started')
        removed = self.docker('rm', '-f', '-v', self.watcher)
        if rec.check(removed.returncode == 0, f'`{self.watcher}` removed', self.describe(removed, 'rm')):
            self.watcher = None

    def step_stats(self, rec):
        self.need('up_ok', 'the installation did not come up')
        self.sleep(self.args.idle_seconds)
        ids = self.container_ids(self.c1.project, running_only=True)
        if not ids:
            raise StepSkip('skipped: no running container')
        result = self.docker('stats', '--no-stream', '--format', '{{json .}}', *ids, timeout=120)
        rec.check(result.returncode == 0, f'docker stats read after {self.args.idle_seconds} s of idle',
                  self.describe(result, 'docker stats'))
        self.stats_rows = parse_json_lines(result.stdout)
        rec.check(bool(self.stats_rows), f'{len(self.stats_rows)} container(s) in the table (see "Measurements")',
                  'docker stats returned no rows')
        df = self.docker('system', 'df')
        if df.returncode == 0:
            self.df_lines = tail_lines(df.stdout, 10)

    def step_down_up(self, rec):
        self.need('up_ok', 'the installation did not come up')
        marker = uuid.uuid4().hex
        self.psql(self.c1, 'CREATE TABLE IF NOT EXISTS acceptance_marker (id integer PRIMARY KEY, v text NOT NULL); '
                           f"INSERT INTO acceptance_marker VALUES (1, '{marker}') "
                           'ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v')
        before = self.snapshot(self.c1)
        self.state['snapshot'] = before
        rec.note(f"before: {before['migrations']} migration row(s), {before['findings']} finding(s), marker written "
                 f"(a table in the `postgres` maintenance database, so the application's own database is not touched)")
        down = self.dc(self.c1, 'down', timeout=300)
        if not rec.check(down.returncode == 0, f'`down` exited 0 after {down.seconds:.1f} s', self.describe(down, 'down')):
            return
        left = self.project_resources(self.c1.project)
        rec.check(not left['containers'] and len(left['volumes']) >= 3,
                  f"after `down`: no container, {len(left['volumes'])} volume(s) kept",
                  f"after `down`: {len(left['containers'])} container(s) and {len(left['volumes'])} volume(s) left")
        up = self.dc(self.c1, 'up', '-d', '--wait', '--wait-timeout', self.args.up_timeout,
                     timeout=self.args.up_timeout + 60)
        rec.check(up.returncode == 0, f'`up -d --wait` after `down` exited 0 after {up.seconds:.1f} s',
                  self.describe(up, 'up after down'))
        rec.check(self.wait_ready(60), '/ready is 200 again', '/ready is not 200 after `down` and `up`')
        after = self.snapshot(self.c1)
        rec.check(after == before, 'the marker, the migration count and the finding count are the same after `up`',
                  f'data changed across `down` and `up`: before {before}, after {after}')
        raw, _ = self.load_secrets(self.c1)
        digests = digests_of(raw)
        rec.check(digests == self.state.get('raw_digests_first'),
                  f'the {len(digests)} raw secret files are unchanged', 'raw secret files changed across `down` and `up`')

    def step_backup_restore(self, rec):
        self.need('up_ok', 'the installation did not come up')
        before = self.state.get('snapshot')
        if not before:
            raise StepSkip('skipped: no snapshot of the data (the down/up step did not run)')
        work = self.ensure_workdir()
        # 1. The plan's backup command: `docker compose exec -T postgres pg_dumpall -U postgres | gzip > file`.
        #    The compression is done here instead of by a shell pipe; the command that runs in the container is the same.
        dump = self.dc(self.c1, 'exec', '-T', 'postgres', 'pg_dumpall', '-U', 'postgres', binary=True,
                       secret_output=True, timeout=900)
        if not rec.check(dump.returncode == 0 and len(dump.stdout) > 0,
                         f'`pg_dumpall` exited 0 after {dump.seconds:.1f} s and wrote {len(dump.stdout)} bytes',
                         self.describe(dump, 'pg_dumpall')):
            return
        text = dump.stdout.decode('utf-8', 'replace')
        for needle in ('CREATE ROLE dashboard', 'CREATE DATABASE dashboard', 'CREATE DATABASE keycloak'):
            rec.check(needle in text, f'the dump holds `{needle}`', f'the dump has no `{needle}`')
        named = self.state.get('raw_by_name') or {}
        in_dump = sorted(name for name, value in named.items() if value and value in text)
        allowed = [name for name in in_dump if name in DUMP_MAY_HOLD]
        other_raw = [name for name in in_dump if name not in DUMP_MAY_HOLD]
        # Values the run knows that are not raw secrets (the administrator's passwords, the import token): none may
        # be in the dump (Keycloak keeps password hashes, the dashboard keeps a token digest).
        # --with-run-scan: the connection's credential (the made-up token) is a known value of the dump as well.
        known = {name: value for name, value in (('connection-credential', self.state.get('scm_token')),) if value}
        known_in_dump = sorted(name for name, value in known.items() if value in text)
        others = self.store.count_in(text) - len(in_dump) - len(known_in_dump)
        for name in allowed:
            rec.note(f'the dump holds the raw value `{name}`, as expected: {DUMP_MAY_HOLD[name]}')
        for name in known_in_dump:
            rec.note(f'the dump holds `{name}`, as expected: {RUN_SCAN_DUMP_MAY_HOLD[name]}')
        for name in sorted(set(known) - set(known_in_dump)):
            rec.note(f'the dump does not hold `{name}` (expected it to: {RUN_SCAN_DUMP_MAY_HOLD[name]})')
        rec.check(not other_raw and others <= 0,
                  f'no other raw secret value and no password or token of this run is in the dump '
                  f'(raw values checked: {len(named)})',
                  f'the dump holds raw secret value(s) it must not: {other_raw or "none"}; other secret values of '
                  f'this run in the dump: {max(others, 0)}')
        rec.note('a backup holds the sign-in client secret in clear and every password hash: keep it like the secrets '
                 'themselves (not with the installation, not readable by others)')
        archive = work / 'dashboard-backup.sql.gz'
        archive.write_bytes(gzip.compress(dump.stdout))
        os.chmod(archive, 0o600)
        plain = work / 'dashboard-backup.sql'
        plain.write_bytes(dump.stdout)
        os.chmod(plain, 0o600)
        rec.note(f'backup file: {archive.stat().st_size} bytes compressed (kept only in a private temporary '
                 f'directory; it holds password hashes and the client secret and is removed at the end)')
        raw, tar_bytes = self.load_secrets(self.c1)
        tar_path = work / 'secrets.tar'
        tar_path.write_bytes(tar_bytes)
        os.chmod(tar_path, 0o600)

        # 2. A restore needs the same dashboard address, so the first installation is stopped (not removed).
        stop = self.dc(self.c1, 'stop', timeout=300)
        if not rec.check(stop.returncode == 0, 'the first installation is stopped to free the port',
                         self.describe(stop, 'stop')):
            return
        c2 = self.c2
        self.touched.add(c2.project)
        rec.note(f'restore target: a second Compose project, `{c2.project}` (this test\'s own project name, given '
                 f'with -p; its volumes are separate from `{self.c1.project}`)')
        # 2a. Put the first installation's raw secrets into the new project's `secrets` volume, then let `init`
        #     derive everything else from them (it keeps a value that exists).
        seed = self.dc(c2, 'run', '--rm', '-T', '--entrypoint', '/bin/sh', 'init', '-c',
                       'mkdir -p /run/dashboard-secrets && tar -x -f - -C /run/dashboard-secrets',
                       stdin_path=tar_path, secret_output=True, timeout=300)
        if not rec.check(seed.returncode == 0, "the first installation's raw secrets are copied into the new "
                         "project's volume", self.describe(seed, 'seed secrets')):
            return
        rec.note('the secrets go in before anything else starts: the dump carries the first installation\'s role '
                 'password hashes and Keycloak\'s client secret, so `init` must derive the database passwords and the '
                 'client secret of the dashboard from the same raw values. An installation that made its own secrets '
                 'cannot use the dump: Keycloak and the dashboard are refused by PostgreSQL ("password authentication '
                 'failed") and the client secrets would differ')
        # 2b. Only PostgreSQL: its set-up script makes the empty roles and databases.
        pg = self.dc(c2, 'up', '-d', '--wait', '--wait-timeout', self.args.up_timeout, 'postgres',
                     timeout=self.args.up_timeout + 60)
        if not rec.check(pg.returncode == 0, f'the empty installation\'s PostgreSQL is up after {pg.seconds:.1f} s',
                         self.describe(pg, 'up postgres')):
            return
        # 2c. The set-up script has already made roles `dashboard` and `keycloak` and their databases: drop them, or the
        #     dump's own CREATE ROLE and CREATE DATABASE fail. (The plan has no restore command: this is one.)
        for sql in ('DROP DATABASE dashboard', 'DROP DATABASE keycloak', 'DROP ROLE dashboard', 'DROP ROLE keycloak'):
            self.psql(c2, sql)
        started = self.clock()
        restore = self.dc(c2, 'exec', '-T', 'postgres', 'psql', '-U', 'postgres', '-d', 'postgres', '-X', '-q',
                          '-f', '-', stdin_path=plain, timeout=900)
        errors = [line for line in (restore.stderr or '').splitlines() if 'ERROR:' in line]
        unexpected = [line for line in errors if 'role "postgres" already exists' not in line]
        rec.check(restore.returncode == 0 and not unexpected,
                  f'psql restored the dump in {self.clock() - started:.1f} s; ERROR lines: {len(errors)}, of which '
                  f'expected (role "postgres" already exists): {len(errors) - len(unexpected)}',
                  f'restore reported {len(unexpected)} unexpected ERROR line(s): ' + ' | '.join(l[:160] for l in unexpected[:4])
                  if unexpected else self.describe(restore, 'restore'))
        # 2d. The rest of the installation starts on the restored data.
        full = self.dc(c2, 'up', '-d', '--wait', '--wait-timeout', self.args.up_timeout,
                       timeout=self.args.up_timeout + 60)
        rec.check(full.returncode == 0, f'the restored installation is up after {full.seconds:.1f} s',
                  self.describe(full, 'up restored'))
        rec.check(self.wait_ready(120), '/ready is 200 in the restored installation',
                  '/ready is not 200 in the restored installation')
        after = self.snapshot(c2)
        rec.check(after == before, 'the marker, the migration count and the finding count equal the original installation\'s',
                  f'restored data differs: original {before}, restored {after}')
        digests = digests_of(self.load_secrets(c2)[0])
        rec.check(digests == self.state.get('raw_digests_first'), 'the restored installation has the same raw secrets',
                  'the restored installation has different raw secrets')
        rows = self.psql(c2, "SELECT usename, count(*) FROM pg_stat_activity WHERE datname = 'dashboard' "
                             "AND backend_type = 'client backend' GROUP BY usename")
        rec.check([r[0] for r in rows] == ['dashboard'], 'the restored application is connected as `dashboard`',
                  f'sessions on `dashboard` after the restore: {rows}')

    def step_logs_clean_final(self, rec):
        self.need('up_ok', 'the installation did not come up')
        self._check_logs(rec, self.c1, 'whole run, first installation,')
        if self.c2.project in self.touched:
            self._check_logs(rec, self.c2, 'whole run, restored installation,')

    def remove_project(self, project):
        """`down -v` of a project this run owns, then a check of what is left. Returns (result, leftovers)."""
        if not self.owned.get(project):
            raise ValueError(f'refusing to remove project {project}: this run did not create it')
        compose = self.c1 if project == self.c1.project else self.c2
        result = self.dc(compose, 'down', '-v', '--remove-orphans', profiles=True, timeout=600)
        return result, self.project_resources(project)

    def step_removal(self, rec):
        if self.args.keep:
            raise StepSkip('skipped: --keep given, the installation is left running')
        for project in (self.c1.project, self.c2.project):
            if not self.owned.get(project):
                rec.note(f'project {project} was not created by this run: not removed')
                continue
            if project not in self.touched:
                rec.note(f'project {project} was never started: nothing to remove')
                continue
            result, left = self.remove_project(project)
            rec.check(result.returncode == 0, f'`--profile "*" down -v --remove-orphans` of {project} exited 0 '
                      f'after {result.seconds:.1f} s', self.describe(result, 'down -v'))
            if rec.check(not any(left.values()), f'{project}: no container, volume or network is left',
                         f'{project}: left over: {left}'):
                self.removed.add(project)
            names = self.docker('volume', 'ls', '--format', '{{.Name}}')
            stray = [n for n in names.stdout.splitlines() if n.startswith(project + '_')] if names.returncode == 0 else []
            if stray:
                rec.fail(f'{project}: volume(s) named {project}_* without the project label exist: {stray}')

    # ---- clean-up, after every outcome -------------------------------------------------------------------------

    def cleanup(self):
        """Remove what this run created and nothing else. A project it did not find empty is never touched."""
        notes = []
        if self.sampler is not None:
            try:
                self.stop_sampler()
            except Exception:
                notes.append('clean-up: the sampler in `web` was not stopped; it ends with the container')
        if self.watcher:
            # Test equipment on the host network, bound to this installation's bridges.
            removed = self.docker('rm', '-f', '-v', self.watcher)
            notes.append(f'clean-up: removed the egress watcher `{self.watcher}`' if removed.returncode == 0
                         else f'clean-up: could not remove the egress watcher `{self.watcher}`; remove it by hand')
            if removed.returncode == 0:
                self.watcher = None
        if self.dast_target:
            # Test equipment on the `runner` network too, removed before `down` for the same reason.
            removed = self.docker('rm', '-f', '-v', self.dast_target)
            notes.append(f'clean-up: removed the DAST target `{self.dast_target}`' if removed.returncode == 0
                         else f'clean-up: could not remove the DAST target `{self.dast_target}`; remove it by hand')
            if removed.returncode == 0:
                self.dast_target = None
        if self.stand_in:
            # Test equipment, on the installation's `runner` network: it goes first, or `down` cannot remove the network.
            removed = self.docker('rm', '-f', '-v', self.stand_in)
            notes.append(f'clean-up: removed the stand-in git host `{self.stand_in}`' if removed.returncode == 0
                         else f'clean-up: could not remove the stand-in git host `{self.stand_in}`; remove it by hand')
            if removed.returncode == 0:
                self.stand_in = None
        if not self.args.keep:
            for project in (self.c1.project, self.c2.project):
                if not self.owned.get(project) or project not in self.touched or project in self.removed:
                    continue
                compose = self.c1 if project == self.c1.project else self.c2
                try:
                    self.dc(compose, 'down', '-v', '--remove-orphans', profiles=True, timeout=600)
                    left = self.project_resources(project)
                except CommandFailed:
                    left = {'containers': [], 'volumes': [], 'networks': []}
                    notes.append(f'clean-up of {project}: could not list what is left')
                for volume in left['volumes']:
                    if self._volume_label(volume) == project:
                        self.docker('volume', 'rm', '-f', volume)
                        notes.append(f'clean-up: removed leftover volume of {project}')
                    else:
                        notes.append('clean-up: left a volume alone that does not carry the project label')
        if self.workdir is not None and not self.args.keep:
            shutil.rmtree(self.workdir, ignore_errors=True)
        elif self.workdir is not None:
            notes.append(f'--keep: the private working directory {self.workdir} holds the backup (password hashes); '
                         f'delete it yourself')
        self.cleanup_notes = notes

    def _volume_label(self, volume):
        result = self.docker('volume', 'inspect', '--format', '{{index .Labels "' + COMPOSE_PROJECT_LABEL + '"}}', volume)
        return result.stdout.strip() if result.returncode == 0 else None

    cleanup_notes = ()


# --------------------------------------------------------------------------------------------------------------------
# Evidence
# --------------------------------------------------------------------------------------------------------------------

def intel_measurements(facts):
    """The measurement lines of the threat intelligence steps; "not measured" where a step did not get there."""
    def seconds(key):
        value = facts.get(key)
        return f'{value:.1f} s' if isinstance(value, (int, float)) else 'not measured'

    lines = [f"- From the answer to EPSS loaded: {seconds('intel_epss_seconds')}; KEV loaded: "
             f"{seconds('intel_kev_seconds')}; the EPSS and KEV run ended: {seconds('intel_epss_kev_seconds')}",
             f"- From the answer to the last advisory load: {seconds('intel_advisory_seconds')}"]
    memory = facts.get('intel_memory')
    if memory:
        lines.append(f"- Web container memory: cgroup peak {human_bytes(memory['peak_before'])} before the answer, "
                     f"{human_bytes(memory['peak'])} after the download; sampled anonymous memory "
                     f"{human_bytes(memory['anon_start'])} at the start, {human_bytes(memory['anon_max'])} highest, "
                     f"{human_bytes(memory['anon_end'])} 30 s after the download; "
                     f"largest gunicorn process peak {human_bytes(facts.get('intel_worker_peak', 0))}")
    if facts.get('intel_tmp_max') is not None:
        lines.append(f"- Web /tmp, highest sample: {human_bytes(facts['intel_tmp_max'])}")
    for label, key in (('Database `dashboard`', 'intel_database'), ('PostgreSQL volume', 'intel_volume')):
        if facts.get(key):
            before, after = facts[key]
            lines.append(f'- {label}: {human_bytes(before)} before, {human_bytes(after)} after')
    for path, key in (('/ready', 'intel_page_ready'), ('/', 'intel_page_projects')):
        if facts.get(key):
            count, bad, slowest = facts[key]
            lines.append(f'- `{path}` during the download: {count} request(s), {bad} not 200, slowest {slowest:.2f} s')
    return lines


def render_evidence(ctx):
    args, facts = ctx.args, ctx.facts
    lines = ['# COMPOSE-01 acceptance run', '']
    lines.append(f'- Date (UTC): {ctx.started_at:%Y-%m-%d %H:%M:%S}')
    lines.append(f'- HEAD: `{args.head}`')
    lines.append(f"- Working tree: {facts.get('tree', 'not compared (git not available on this machine)')}")
    lines.append(f"- Docker: client {facts.get('docker_client', '?')}, server {facts.get('docker_server', '?')}; "
                 f"Compose {facts.get('compose', '?')}")
    lines.append(f"- Machine: {facts.get('machine', '?')} (engine reports {facts.get('engine_arch', '?')}), "
                 f"{facts.get('cpus', '?')} CPUs, {facts.get('mem_bytes', '?')} bytes of memory, {facts.get('os', '?')}")
    lines.append(f"- Application image: {facts.get('image', '?')}"
                 + (f" ({facts['image_size']} bytes|architecture)" if facts.get('image_size') else ''))
    lines.append(f'- Compose project names (this test\'s own names, passed with -p): installation `{args.project}`, '
                 f'restore target `{args.restore_project}`')
    lines.append(f'- Options: port {args.port}, Keycloak port {ctx.keycloak_port}, idle wait {args.idle_seconds} s, '
                 f'build tag {getattr(args, "build_tag", None) or "as compose.yml names it"}, build file '
                 f'{"not used (--image)" if args.image else "used"}, --keep {args.keep}, --reuse {args.reuse}, '
                 f'--with-sign-in {args.with_sign_in}, --with-run-scan {getattr(args, "with_run_scan", False)}, '
                 f'--with-dast {getattr(args, "with_dast", False)}, '
                 f'--with-threat-intel {getattr(args, "with_threat_intel", False)}'
                 + (f', runner image {args.runner_image}' if getattr(args, 'runner_image', None) else ''))
    if ctx.interrupted:
        lines.append('- The run was interrupted; the steps below are what was reached.')
    verdict = 'PASS' if ctx.ok() else 'FAIL'
    counts = {s: sum(1 for r in ctx.results if r.status == s) for s in ('pass', 'fail', 'skip')}
    lines += ['', f"## Result: {verdict} ({counts['pass']} passed, {counts['fail']} failed, {counts['skip']} skipped)", '']
    lines += ['| # | Step | Result | Seconds |', '|---|---|---|---|']
    for number, result in enumerate(ctx.results, 1):
        lines.append(f'| {number} | {result.title} (`{result.name}`) | {result.status or "?"} | {result.seconds:.1f} |')

    lines += ['', '## Measurements', '']
    for label, key in (('Build', 'build_seconds'), ('`up -d --wait`, first start', 'up_seconds'),
                       ('First /ready 200 after the start of `up`', 'first_ready_seconds'),
                       ('Web container start to first /ready 200', 'web_start_to_ready'),
                       ('First migration run, from the web log', 'migration_window')):
        value = facts.get(key)
        lines.append(f'- {label}: {f"{value:.1f} s" if isinstance(value, (int, float)) else "not measured"}')
    if getattr(args, 'with_threat_intel', False):
        lines += intel_measurements(facts)
    if getattr(args, 'with_run_scan', False):
        value = facts.get('scanner_data_ready_seconds')
        lines.append(f'- Runner container start to Trivy announced (its scanner data downloaded): '
                     f'{f"{value:.0f} s" if isinstance(value, (int, float)) else "not measured"}')
        for label, key in (('when Trivy was announced', 'data_sizes_ready'), ('after the scans', 'data_sizes_final')):
            sizes = facts.get(key)
            if sizes:
                parts = ', '.join(f'{name} {human_bytes(sizes[name])}' for name in DATA_COMPONENTS if name in sizes)
                total = sum(sizes.get(name, 0) for name in DATA_COMPONENTS)
                lines.append(f'- Runner scanner data {label}: {parts or "none"}; together {human_bytes(total)}')
        if facts.get('runner_peak_memory'):
            lines.append(f"- Runner memory, highest reading while it downloaded and scanned: "
                         f"{human_bytes(facts['runner_peak_memory'])}")
        if facts.get('runner_image_size'):
            lines.append(f"- Runner image {facts.get('runner_image', '?')}: {facts['runner_image_size']} bytes")
        for scanner, scan in sorted((ctx.state.get('scans') or {}).items()):
            lines.append(f"- Scan #{scan['job']} ({scanner}): `{scan['status']}`"
                         + (f", {scan['seconds']} s from queued to finished" if scan.get('seconds') else ''))
    if getattr(args, 'with_dast', False):
        if facts.get('zap_image'):
            lines.append(f"- ZAP image {facts['zap_image']}: "
                         + ('already on the machine before `--profile dast up`' if facts.get('zap_image_present_before')
                            else 'pulled by `--profile dast up`')
                         + (f", {facts['zap_image_size']} bytes" if facts.get('zap_image_size') else ''))
        value = facts.get('dast_up_seconds')
        lines.append(f'- `--profile dast up -d --wait`: {f"{value:.1f} s" if isinstance(value, (int, float)) else "not run"}')
        scan = ctx.state.get('dast_scan')
        if scan:
            lines.append(f"- Scan #{scan['job']} (ZAP, passive): `{scan['status']}`"
                         + (f", {scan['seconds']} s from queued to finished" if scan.get('seconds') else ''))
        if facts.get('dast_findings') is not None:
            lines.append(f"- ZAP findings on the Environment: {facts['dast_findings']}")
        if facts.get('dast_runner_peak_memory'):
            lines.append(f"- DAST runner memory, highest reading while the scan ran: "
                         f"{human_bytes(facts['dast_runner_peak_memory'])}")
        if facts.get('zap_old_release_lines') is not None:
            lines.append(f"- ZAP's \"over a year old\" line in the DAST runner's log: {facts['zap_old_release_lines']} time(s)")
    if ctx.stats_rows:
        lines += ['', f'`docker stats --no-stream` after {args.idle_seconds} s of idle, first installation:', '',
                  '| Container | CPU | Memory | Memory % | PIDs |', '|---|---|---|---|---|']
        for row in sorted(ctx.stats_rows, key=lambda r: r.get('Name', '')):
            lines.append(f"| {row.get('Name', '?')} | {row.get('CPUPerc', '?')} | {row.get('MemUsage', '?')} | "
                         f"{row.get('MemPerc', '?')} | {row.get('PIDs', '?')} |")
    if ctx.df_lines:
        lines += ['', '`docker system df` (the whole Docker host, not only this installation):', '', '```']
        lines += ctx.df_lines
        lines += ['```']

    lines += ['', '## Steps', '']
    for number, result in enumerate(ctx.results, 1):
        lines.append(f'### {number}. {result.title} ({result.status}, {result.seconds:.1f} s)')
        lines.append('')
        for note in result.notes or ['(nothing recorded)']:
            lines.append(f'- {note}')
        lines.append('')

    not_run = [r for r in ctx.results if r.status == 'skip']
    lines += ['## Not run', '']
    if not_run:
        for result in not_run:
            lines.append(f'- {result.title}: {result.notes[0] if result.notes else "skipped"}')
    else:
        lines.append('- Every step ran.')
    for note in ctx.cleanup_notes:
        lines.append(f'- {note}')

    lines += ['', '## Commands run (arguments only; no output)', '', '| Exit | Seconds | Command |', '|---|---|---|']
    for text, code, seconds in ctx.commands:
        lines.append(f'| {code} | {seconds:.1f} | `{text}` |')
    lines.append('')
    return ctx.store.scrub('\n'.join(lines)).replace(str(ROOT), '<repo>')


# --------------------------------------------------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------------------------------------------------

def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description='COMPOSE-01 acceptance run: up, checks, down, backup and restore, removal; writes an evidence file.')
    parser.add_argument('--head', required=True, help='the git HEAD under test (recorded in the evidence)')
    parser.add_argument('--evidence', required=True, help='path of the Markdown evidence file to write')
    parser.add_argument('--project', default=DEFAULT_PROJECT, type=validate_project_name,
                        help=f'Compose project name of the installation under test (default {DEFAULT_PROJECT})')
    parser.add_argument('--restore-project', default=DEFAULT_RESTORE_PROJECT, type=validate_project_name,
                        help=f'project name of the empty installation the backup is restored into '
                             f'(default {DEFAULT_RESTORE_PROJECT})')
    parser.add_argument('--port', type=int, default=8080, help='dashboard port on 127.0.0.1 (INSTALL_DASHBOARD_PORT)')
    parser.add_argument('--image', help='use this application image (INSTALL_DASHBOARD_IMAGE) and do not build')
    parser.add_argument('--skip-build', action='store_true', help='use the image that already exists')
    parser.add_argument('--keep', action='store_true', help='leave the installation running; remove nothing')
    parser.add_argument('--reuse', action='store_true',
                        help='accept a project that already has containers or volumes (nothing of it is removed)')
    parser.add_argument('--with-sign-in', action='store_true',
                        help='also run the sign-in, product, token and import steps (need Keycloak: part K2)')
    parser.add_argument('--keycloak-port', type=int, default=8081,
                        help='Keycloak port on 127.0.0.1 (INSTALL_KEYCLOAK_PORT); Keycloak listens on it inside too')
    parser.add_argument('--keycloak-url', default=None,
                        help='the address the realm issuer is expected to start with (sign-in steps only; default '
                             'http://keycloak.localhost:<keycloak port>)')
    parser.add_argument('--build-tag',
                        help='build the application image under this tag (INSTALL_DASHBOARD_IMAGE) instead of the tag '
                             'compose.yml names, so the run does not replace an image another installation uses')
    parser.add_argument('--with-run-scan', action='store_true',
                        help='also scan a repository with each enabled scanner through Run scan, against a stand-in '
                             'git host the script starts (test equipment; implies --with-sign-in)')
    parser.add_argument('--with-dast', action='store_true',
                        help='also start the `dast` profile and run a passive ZAP scan through the DAST Run scan page, '
                             'against a small web application the script starts (test equipment; implies '
                             '--with-sign-in)')
    parser.add_argument('--with-threat-intel', action='store_true',
                        help='also answer the threat intelligence question with "on" and measure the first download '
                             '(EPSS, KEV, advisories; needs the internet; implies --with-sign-in)')
    parser.add_argument('--intel-timeout', type=int, default=1800,
                        help='seconds to wait for each of the two download steps')
    parser.add_argument('--keycloak-image',
                        help='the Keycloak image (INSTALL_KEYCLOAK_IMAGE), for a run with --image')
    parser.add_argument('--runner-image',
                        help='the scan runner image (INSTALL_RUNNER_IMAGE): the tag the build gives it, or the image '
                             'to use with --image')
    parser.add_argument('--scanner-data-timeout', type=int, default=3600,
                        help='seconds to wait for the runner to announce Trivy (its first data download)')
    parser.add_argument('--scan-timeout', type=int, default=1200, help='seconds one scan may take to end')
    parser.add_argument('--idle-seconds', type=int, default=60, help='wait this long before docker stats')
    parser.add_argument('--up-timeout', type=int, default=900, help='seconds `up --wait` may take')
    parser.add_argument('--build-timeout', type=int, default=3600, help='seconds the build may take')
    args = parser.parse_args(argv)
    if args.with_run_scan or args.with_dast or args.with_threat_intel:
        args.with_sign_in = True
    return args


def main(argv=None, *, runner=None, http=None, sleep=time.sleep, clock=time.monotonic):
    args = parse_args(argv)
    ctx = Context(args, runner=runner, http=http, sleep=sleep, clock=clock)
    try:
        ctx.run_all()
    except KeyboardInterrupt:
        ctx.interrupted = True
    except Exception as exc:
        failed = StepResult('script', 'The script itself', 'fail')
        failed.note(f'FAILED: unexpected {type(exc).__name__} outside any step')
        ctx.results.append(failed)
    finally:
        try:
            ctx.cleanup()
        except Exception as exc:
            ctx.cleanup_notes = list(ctx.cleanup_notes) + [f'clean-up failed: {type(exc).__name__}']
    try:
        text = render_evidence(ctx)
        path = Path(args.evidence)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        print(f'evidence written to {path}')
    except OSError as exc:
        print(f'could not write the evidence file: {type(exc).__name__}', file=sys.stderr)
        return 2
    for result in ctx.results:
        print(f'{result.status or "?":5} {result.seconds:7.1f} s  {result.title}')
    print(f'result: {"PASS" if ctx.ok() else "FAIL"}')
    return 0 if ctx.ok() else 1


if __name__ == '__main__':
    sys.exit(main())
