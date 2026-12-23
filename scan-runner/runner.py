#!/usr/bin/env python3
"""Small, auditable entrypoint dispatcher for the Kubernetes scan contract."""
import argparse
import csv
import ctypes
import fcntl
import glob
import gzip
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import uuid
import zipfile
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.parsers import expat
from urllib.parse import unquote


def _run(argv):
    return subprocess.run(argv, check=False).returncode


#: A failed scanner's last stderr lines travel to the callback as `error_tail` (task metadata) and `scanner_error`
#: (the upload form), so the scan page can say why even when the dashboard may not read pod logs. Bounded twice:
#: this many bytes are kept while the scanner runs, ERROR_TAIL_CHARS after redaction. The runner's contract, not a
#: knob: services/scan_diagnostics_service.SCANNER_OUTPUT_CHARS keeps the same number.
ERROR_TAIL_BYTES = 8192
ERROR_TAIL_CHARS = 300

#: The shapes services/scan_log_service.redact_log masks: the same table, entry for entry, kept in step by tests. The
#: scanner containers hold no credential of ours, but a scanner echoes what it was given: a mirror URL with a password,
#: an SCM token in a repository file it names, a registry credential from its environment.
#:
#: Linear time on any text (a log is untrusted input): no repeat nests in another, two neighbouring repeats never match
#: the same character, and a name is read only from the start of a run of name characters (the look-behind), where
#: one look-ahead finds the credential word in it. A failed match therefore never re-reads a run. The obvious
#: `[\w.-]*(?:token|...)[\w.-]*\s*[:=]` re-reads it from every position: cubic on `tokentoken...`.
#: tests/test_scan_runner_failure_report.py feeds each pattern 100 KB built to make it backtrack.
_SECRET_NAME = (r'(?:token|secret|password|passwd|passphrase|credential|authorization|api[_-]?key|private[_-]?key'
                r'|(?:\b|_)auth\b)')
_REDACTIONS = (
    # Terminal control: an OSC sequence (to BEL or ST; an ESC ends its text), a CSI sequence, any other control.
    (re.compile(r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)'), ''),
    (re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]'), ''),
    (re.compile(r'[\x00-\x08\x0b-\x1f\x7f]'), ''),
    # A login in a URL: https://user:password@host (the user part stops at the first colon).
    (re.compile(r'(?i)(https?://)[^\s/@:]+:[^\s/@]+@'), r'\1[REDACTED]@'),
    # An authorization scheme and its credential: Bearer <token>, Basic <base64>, token <token>.
    (re.compile(r'(?i)(\b(?:bearer|basic|token)\s+)[\w.\-/+=]{8,}'), r'\1[REDACTED]'),
    # A name with a credential word in it, `:` or `=`, the value: password=x, "token": "x", SEMGREP_APP_TOKEN=x,
    # AWS_SECRET_ACCESS_KEY=x, X-Api-Key: x, Authorization: x, //registry/:_authToken=x, _auth=x.
    (re.compile(r'(?i)(?<![\w.-])(?=[\w.-]*?' + _SECRET_NAME + r')([\w.-]+["\x27]?\s*[:=]\s*)[^\s,;]+'),
     r'\1[REDACTED]'),
    # A password or API key named, then its quoted value: PASSWORD "x". Not secret or token: Kubernetes says
    # `secrets "<name>" not found` and a parser `unexpected token "}"`, and both are worth reading.
    (re.compile(r'(?i)(?<![\w.-])(?=[\w.-]*?(?:password|passwd|passphrase|api[_-]?key))([\w.-]+[ \t]+)'
                r'["\x27][^\s"\x27]+["\x27]'), r'\1[REDACTED]'),
    # Tokens by their published prefix: GitLab, GitHub, Docker Hub and this application's API tokens; npm, Semgrep,
    # AWS access keys and Google OAuth access tokens, with their length.
    (re.compile(r'\b(?:glpat-|gldt-|glcbt-|glrt-|glptt-|glft-|gloas-|gh[pousr]_|github_pat_|dckr_pat_|sec_live_)'
                r'[A-Za-z0-9_-]+'), '[REDACTED]'),
    (re.compile(r'\b(?:npm_[A-Za-z0-9]{30,}|sgp_[A-Za-z0-9]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}\b|ya29\.[\w-]{20,})'),
     '[REDACTED]'),
)


def redact(text):
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def error_tail(raw):
    """The last ERROR_TAIL_CHARS of a scanner's stderr as one line, redacted; '' when it wrote nothing."""
    text = redact(raw.decode('utf-8', errors='replace'))
    return ' '.join(text.split())[-ERROR_TAIL_CHARS:].strip()


#: INT-09-MVN-C: Trivy cannot read a Maven dependency's version from a parent POM or an imported BOM without a Maven
#: registry (`--offline-scan` never asks one). It logs `WARN [pom] Dependency version cannot be determined. Child
#: dependencies will not be found.` (verified in Trivy 0.77.0, `pkg/dependency/parser/java/pom/artifact.go`
#: `emptyVersionWarn`), exits 0 and writes a valid report that simply lacks those dependencies and their
#: whole subtree: measured 166 vulnerability IDs online against 0 offline on 0.74.0 for a spring-boot-starter-parent
#: project (internal review evidence INT-09). The runner counts the warning so the scan result can say
#: "incomplete" instead of passing for clean. Matched on the `[pom]` tag and the fixed phrase, case-insensitively, so a
#: timestamp, level or colour around them does not matter; the count is all that travels, never the log text.
MAVEN_VERSION_WARNING = re.compile(r'(?i)\[pom\][^\n]*dependency version cannot be determined')
#: A log line longer than this is tested as it stands and the rest of it dropped, so a scanner that never writes a
#: newline cannot grow the buffer.
_LOG_LINE_MAX_BYTES = 8192


class StderrTail(bytes):
    """The stderr tail `run_scanner_process` returns: plain bytes, plus what the whole log said (not only its last
    ERROR_TAIL_BYTES). A caller or test double that returns plain bytes simply has no counts."""
    maven_version_warnings = 0


class _LogLineCounter:
    """Counts the lines of a byte stream that match a pattern, whatever the chunk boundaries."""

    def __init__(self, pattern):
        self.pattern = pattern
        self.count = 0
        self._partial = b''

    def feed(self, chunk):
        data = self._partial + chunk
        *lines, self._partial = data.split(b'\n')
        for line in lines:
            self._test(line)
        if len(self._partial) > _LOG_LINE_MAX_BYTES:
            self._test(self._partial)
            self._partial = b''

    def finish(self):
        self._test(self._partial)
        self._partial = b''
        return self.count

    def _test(self, line):
        if self.pattern.search(line[:_LOG_LINE_MAX_BYTES].decode('utf-8', errors='replace')):
            self.count += 1


def run_scanner_process(argv):
    """Run the scanner with its stdout and stderr still going to the container's log; (exit code, stderr tail).

    The tail is a `StderrTail`: bytes, with `maven_version_warnings` counting Trivy's `[pom]` version warning over the
    whole log (see MAVEN_VERSION_WARNING).

    A binary the image does not carry is the runner's own failure, reported like a scanner's (127, the shell's code
    for a missing command) instead of a traceback that ends the pod: the exit code and the reason then reach the
    callback like any other.
    """
    try:
        process = subprocess.Popen(argv, stderr=subprocess.PIPE)
    except OSError as exc:
        return 127, f'{argv[0]}: {exc.strerror or exc}'.encode()
    tail = bytearray()
    warnings = _LogLineCounter(MAVEN_VERSION_WARNING)
    with process.stderr:
        for chunk in iter(lambda: process.stderr.read1(4096), b''):
            _forward_stderr(chunk)
            warnings.feed(chunk)
            tail += chunk
            if len(tail) > ERROR_TAIL_BYTES:
                del tail[:-ERROR_TAIL_BYTES]
    result = StderrTail(bytes(tail))
    result.maven_version_warnings = warnings.finish()
    return process.wait(), result


def _forward_stderr(chunk):
    """To the container's log, as if the scanner had written it itself."""
    buffer = getattr(sys.stderr, 'buffer', None)
    if buffer is not None:
        buffer.write(chunk)
        buffer.flush()
    else:                                   # a text-only stderr (a test harness)
        sys.stderr.write(chunk.decode('utf-8', errors='replace'))
        sys.stderr.flush()


def _rules_digest(roots):
    """sha256 over the rule files under `roots`: sorted relative paths and each file's own sha256.

    Hidden entries are skipped, which is what makes a ConfigMap volume hash like the same files on disk: Kubernetes
    exposes each key as a symlink into `..data/`, a symlink to a timestamped `..<date>` directory.
    """
    entries = []
    for root in roots:
        if os.path.isfile(root):
            entries.append((os.path.basename(root), root))
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=True):
            dirnames[:] = sorted(name for name in dirnames if not name.startswith('.'))
            for name in filenames:
                if not name.startswith('.'):
                    path = os.path.join(dirpath, name)
                    entries.append((os.path.relpath(path, root), path))
    digest = hashlib.sha256()
    for relative, path in sorted(entries):
        with open(path, 'rb') as handle:
            digest.update(f'{relative}\0{hashlib.sha256(handle.read()).hexdigest()}\n'.encode())
    return 'sha256:' + digest.hexdigest()


def _flag_value(argv, flag):
    return next((argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == flag), None)


def _trivy_db_line(directory, name):
    path = os.path.join(directory, 'metadata.json')
    if not os.path.isfile(path):
        return None
    with open(path, encoding='utf-8') as handle:
        meta = json.load(handle)
    updated = str(meta.get('UpdatedAt') or '')[:19]
    return f"{name} {meta.get('Version', '?')} {updated}Z" if updated else f"{name} {meta.get('Version', '?')}"


def _osv_database_date(path):
    """The date of one offline OSV database (an `all.zip`): its newest member's zip time, else the file's own time.

    OSV-Scanner 2.6.0, the version this image pins, reads `<dir>/osv-scalibr/<Ecosystem>/all.zip`, not the
    `osv-scanner/` its documentation names (checked offline with the real binary: a database under `osv-scanner/`
    is "not available", one under `osv-scalibr/` is loaded).

    OSV's own dumps carry no time on their members: in the NuGet, Go, crates.io and RubyGems dumps of 2026-09-30 every
    member reads 1980-00-00 00:00:00 in the zip's central directory (month 0, which is not a date). A database filled
    from the intel feed's export script or by `osv-scanner --download-offline-databases` is therefore dated by its
    file. The export script sets the file's time to the dump's own date (the newest advisory it holds); a plain
    download has the day it was fetched. A volume with a feed delta merged in (`export_scanner_db.py --delta`) is dated
    by the delta: the file's time is the delta's date, and so is the zip time of each record the delta wrote, which is
    what this function reads first, so the database reads as the delta's day, not the snapshot's.
    """
    newest = None
    with zipfile.ZipFile(path) as archive:            # the central directory only; no advisory is read
        for info in archive.infolist():
            try:
                moment = datetime(*info.date_time)
            except ValueError:                        # a zero zip date is month 0 and day 0: no date at all
                continue
            newest = moment if newest is None else max(newest, moment)
    if newest is None:
        newest = datetime.fromtimestamp(os.path.getmtime(path), timezone.utc).replace(tzinfo=None)
    return newest


def scanner_db_version(scanner, scanner_argv, environ):
    """What `task.db_version` records (AIR-06): the date of the vulnerability data the scan used.

    Trivy: each database's schema version and UpdatedAt from its metadata.json, downloaded or mounted alike
    (`<cache>/db/metadata.json` schema 2 and `<cache>/java-db/metadata.json` schema 1; verified in Trivy 0.77.0,
    `pkg/db/db.go` `Dir`, `pkg/javadb/client.go` `dbDir`, `trivy-db` `SchemaVersion = 2`, `trivy-java-db`
    `SchemaVersion = 1`). OSV:
    offline, the OLDEST date among the local databases (`_osv_database_date`, INT-02-F6: one stale ecosystem next to
    fresh ones must show, so the volume is as old as its oldest dump); online it asks osv.dev and there is no local
    date.
    """
    if scanner in ('Trivy', 'Trivy Image'):
        cache = _flag_value(scanner_argv, '--cache-dir') or os.path.join(environ.get('HOME', '/tmp'), '.cache', 'trivy')
        lines = [line for line in (_trivy_db_line(os.path.join(cache, 'db'), 'trivy-db'),
                                   _trivy_db_line(os.path.join(cache, 'java-db'), 'java-db')) if line]
        return '; '.join(lines) or None
    if scanner == 'Dependency-Check':
        if '--noupdate' not in scanner_argv:
            return None                       # the scan's own update (feed off, no volume): no local database date
        return depcheck_db_version(_flag_value(scanner_argv, '--data'))
    if scanner == 'OSV-Scanner':
        if '--offline' not in scanner_argv:
            return 'osv online'
        oldest, ecosystems = None, 0
        for path in _osv_database_files(environ):
            ecosystems += 1
            moment = _osv_database_date(path)
            oldest = moment if oldest is None else min(oldest, moment)
        if oldest is None:
            return 'osv offline: no local database'
        return (f'osv offline {oldest:%Y-%m-%dT%H:%M:%S} '
                f'({ecosystems} ecosystem{"s" if ecosystems != 1 else ""})')
    if scanner == 'Grype':
        return grype_db_version(environ)
    return None


#: Longest `grype db status` may run: it reads the database's metadata and nothing else.
GRYPE_DB_STATUS_TIMEOUT = 30


def grype_db_version(environ):
    """`task.db_version` of a Grype scan (MS-GRYPE-01): `grype-db <schema> built <UTC time>` (`grype-db v6.1.10 built
    2026-12-11T06:24:32Z`; `schemaVersion` and `built` of Grype 0.122.1's JSON), read with
    `grype db status -o json` from the cache directory the scan used (`GRYPE_DB_CACHE_DIR`). Never raises and never
    touches the exit code: a database that cannot be read gives None (and a scan that failed for it already says so).
    The command is told not to update anything and not to look for a new Grype release, so it cannot reach the network."""
    cache = environ.get('GRYPE_DB_CACHE_DIR')
    if not cache:
        return None
    env = {**environ, 'GRYPE_DB_AUTO_UPDATE': 'false', 'GRYPE_CHECK_FOR_APP_UPDATE': 'false'}
    try:
        done = subprocess.run(['grype', 'db', 'status', '-o', 'json'], env=env, capture_output=True, timeout=GRYPE_DB_STATUS_TIMEOUT,
                              check=False)
        data = json.loads(done.stdout.decode('utf-8', errors='replace'))
        built = str(data.get('built') or '')[:19]
        schema = str(data.get('schemaVersion') or '?')[:12]
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError):
        return None
    return f'grype-db {schema} built {built}Z' if built else None


def _osv_database_files(environ):
    """The `<OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY>/osv-scalibr/<Ecosystem>/all.zip` files that exist, in ecosystem order."""
    root = os.path.join(environ.get('OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY', ''), 'osv-scalibr')
    paths = []
    for ecosystem in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        path = os.path.join(root, ecosystem, 'all.zip')
        if os.path.isfile(path):
            paths.append(path)
    return paths


#: Exit code of an offline OSV-Scanner scan that did not start because the local OSV database holds no dump (sysexits
#: EX_CONFIG, like DEPCHECK_NOT_STARTED). Not 1: that is OSV-Scanner's own "findings" code, which the dashboard reads as
#: a completed scan.
OSV_NOT_STARTED = 78


def osv_offline_prepare(scanner_argv, environ):
    """Whether an offline OSV-Scanner scan may start: None when the local database holds at least one ecosystem dump,
    else `(db_version, message)` and the scan must not start.

    The guard is "data present", not ".complete present": a hand-filled volume (real `osv-scalibr/<Ecosystem>/all.zip`
    files, no `.complete`, AIR-06) passes; an empty or missing directory (a volume whose data was lost, a directory the
    kubelet made for a `subPath`) does not, and is never reported as a scan with no findings. `db_version` is
    `osv offline: no local database`, the line `scanner_db_version` always wrote for that state. The message is fixed
    text: no exception, no path from the scan's source."""
    if '--offline' not in scanner_argv:
        return None
    if any(os.path.getsize(path) > 0 for path in _osv_database_files(environ)):
        return None
    root = os.path.join(environ.get('OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY', ''), 'osv-scalibr')
    return ('osv offline: no local database',
            f'no OSV database in {root}: the scanner database volume holds no ecosystem dump (osv-scalibr/<Ecosystem>/'
            'all.zip), so a scan would have read as clean; fill it with the intel feed export or run the scanner '
            'data updater')


#: INT-09 part 9, P9-3 (ii): where the Job mounts the volume's `depcheck/` (read-only; `k8s_scan_job_service.DEPCHECK_DB_PATH`)
#: and what run-scanner does with it. The Job points Dependency-Check at a copy in /tmp (`--data /tmp/depcheck-data`,
#: K5 = 2: a read-only open of the H2 file is not verified), so the copy is made here, once, before the scan starts.
DEPCHECK_VOLUME_PATH = '/db/depcheck'
#: Exit code of a scan that did not start because its database was missing or from another version (sysexits EX_CONFIG).
DEPCHECK_NOT_STARTED = 78


def _depcheck_state(data_dir):
    """`updated.json` of a Dependency-Check data directory as a dict, or None."""
    try:
        with open(os.path.join(data_dir, 'updated.json'), encoding='utf-8') as handle:
            state = json.load(handle)
    except (OSError, ValueError, RecursionError):
        return None
    return state if isinstance(state, dict) else None


def depcheck_db_version(data_dir):
    """`task.db_version` of a scan that read the database in `data_dir`: `depcheck <NVD data date, UTC> (dc <version>,
    feed <sequence>)`, the format scan_readiness_service reads. None when `data_dir` has no `updated.json`."""
    state = _depcheck_state(data_dir) if data_dir else None
    if state is None:
        return None
    as_of = str(state.get('nvd_as_of') or '')[:19]
    sequence = state.get('feed_sequence')
    return (f"depcheck {as_of or 'unknown'} (dc {str(state.get('dc_version') or '?')[:20]}, "
            f"feed {sequence if isinstance(sequence, int) and not isinstance(sequence, bool) else '-'})")


def depcheck_prepare(scanner_argv, environ, source=None):
    """Make the volume's Dependency-Check database ready for a `--noupdate` scan, or say why the scan must not start.

    Returns None when Dependency-Check may start (the database was copied to the Job's `--data` directory), else
    `(db_version, message)`: `depcheck no_database` when `<source>/data` holds no built database, `depcheck
    db_version_mismatch: <built by> != <image>` when it was built by another Dependency-Check version (the H2 format
    follows the version), `depcheck copy_failed: <reason>` when the copy did not fit or could not be made. The message
    is what the scan page shows as the reason."""
    target = _flag_value(scanner_argv, '--data')
    data = os.path.join(source or DEPCHECK_VOLUME_PATH, 'data')
    if not target:
        return 'depcheck no_database', 'Dependency-Check was started without --data: no database to read'
    state = _depcheck_state(data)
    if state is None or not os.path.isfile(os.path.join(data, 'odc.mv.db')):
        return ('depcheck no_database',
                f'no Dependency-Check database in {data}: the intel feed has not been exported to the volume with '
                'export_scanner_db.py --depcheck, or the depcheck-update job has not run yet')
    built = str(state.get('dc_version') or '')
    image = environ.get('DEPENDENCY_CHECK_VERSION') or DEPCHECK_PINNED_VERSION
    if built != image:
        return (f'depcheck db_version_mismatch: {built[:30]} != {image[:30]}',
                f'the database was built by Dependency-Check {built or "(unknown)"}, this image runs {image}: the '
                'database format follows the version; run the depcheck-update job of this image')
    try:
        shutil.rmtree(target, ignore_errors=True)
        shutil.copytree(data, target, ignore=shutil.ignore_patterns('*.lock.db', '*.trace.db'))
    except (OSError, shutil.Error) as exc:
        reason = getattr(exc, 'strerror', None) or type(exc).__name__
        return (f'depcheck copy_failed: {reason}'[:100],
                f'the Dependency-Check database could not be copied to {target} ({reason}); /tmp may be too small '
                '(MANUAL_SCAN_TMP_SIZE_LIMIT)')
    return None


#: Manual Scan 07, part 07-3: what the build sandbox (`build-sandbox` init container, plan
#: internal plan MANUAL-SCAN-07 section 1.7) leaves in the Job's `/build` volume, and what run-scanner does
#: with it. A Job without the sandbox has no file there and is what it always was. With the file, Dependency-Check is
#: not started when no module was resolved (exit 79): a project whose dependencies could not be resolved must not read
#: as a clean scan. When only some were, it runs and the task meta says how many (`build_resolution_summary`).
BUILD_RESOLVE_PATH = '/build/resolve.json'
#: Exit code of a scan that did not start because the build sandbox resolved no module (the plan's BUILD_UNRESOLVED).
BUILD_UNRESOLVED = 79
#: The file is written by code the repository controls, so it is read as hostile: bounded, regular files only.
BUILD_RESOLVE_MAX_BYTES = 1024 * 1024
BUILD_RESOLVE_MAX_MODULES = 2000
BUILD_RESOLVE_MAX_PATH = 512
BUILD_RESOLVE_MAX_HOSTS = 100
BUILD_RESOLVE_MAX_TEXT = 1000
BUILD_MODULE_TOOLS = ('maven', 'gradle', 'dotnet')
#: MS-07N (plan internal plan MS-07N, part 07N-3): whose modules decide whether a scanner starts.
#: Dependency-Check reads the jars Maven and Gradle resolved, Trivy the lock files `dotnet restore` wrote; a resolved
#: .NET project must not let Dependency-Check start over modules nobody resolved, nor the other way round.
BUILD_CONSUMED_TOOLS = {'Dependency-Check': ('maven', 'gradle'), 'Trivy': ('dotnet',)}
#: The Trivy container sees only the build volume's `deps` directory (plan V11), where the sandbox writes the same file.
BUILD_DEPS_PATH = '/build/deps'
BUILD_RESOLVE_TRIVY_PATH = '/build/deps/resolve.json'
#: Exit code of a Trivy scan whose second pass, over the lock files the sandbox wrote, failed or could not be merged into
#: the report: the report would lack the .NET projects, so it must not read as complete (07N-3).
TRIVY_BUILD_DEPS_FAILED = 78
#: MS-TRIVY-01: the runner's own code when the per-target Trivy reports of a scope with several paths could not be merged
#: (a failed pass keeps Trivy's own exit code, like a single failed run).
TRIVY_TARGETS_FAILED = 77
#: The lock files the second Trivy pass reads: at most this many, each at most this large (written by repository code).
BUILD_DEPS_MAX_LOCK_FILES = 1000
BUILD_DEPS_MAX_LOCK_BYTES = 16 * 1024 * 1024
BUILD_MODULE_STATUSES = ('resolved', 'failed', 'timed_out', 'refused')
#: How much of the first failed module's reason goes into the refusal text (error_tail keeps 300 characters in all).
BUILD_REASON_CHARS = 100


class BuildResolveInvalid(Exception):
    """`/build/resolve.json` is not what the plan's section 1.7 describes; the message says what is wrong."""


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value):
    return (_is_int(value) or isinstance(value, float)) and value == value and value not in (float('inf'), float('-inf'))


def _assert_encodable(value):
    """Every string of the document (keys too) must be text UTF-8 can carry. A JSON string may hold a lone surrogate
    (`"\\ud800"`): `json.loads` accepts it, and what the runner builds from it, the uploader sends and the application
    shows cannot be encoded (MS07-09). The file is refused as a whole, like any other schema error."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any(0xD800 <= ord(char) <= 0xDFFF for char in item):
                raise BuildResolveInvalid('it holds text that cannot be encoded')
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _build_module_path(value):
    """A module's path as the sandbox writes it: relative, no `..`, no absolute or drive-style start, printable."""
    if not isinstance(value, str) or not value or len(value) > BUILD_RESOLVE_MAX_PATH:
        raise BuildResolveInvalid('a module path is not a short string')    # the root module is '.', never ''
    if any(ord(char) < 32 or ord(char) == 127 or char == '\\' for char in value):
        raise BuildResolveInvalid('a module path has a control character or a backslash')
    if value.startswith('/') or re.match(r'^[A-Za-z]:', value):
        raise BuildResolveInvalid('a module path is absolute')
    if any(part == '..' for part in value.split('/')):
        raise BuildResolveInvalid('a module path leaves the source tree')
    return value


def _build_module(raw):
    if not isinstance(raw, dict):
        raise BuildResolveInvalid('a module is not an object')
    path = _build_module_path(raw.get('path'))
    if raw.get('tool') not in BUILD_MODULE_TOOLS:
        raise BuildResolveInvalid('a module has an unknown tool')
    status = raw.get('status')
    if status not in BUILD_MODULE_STATUSES:
        raise BuildResolveInvalid('a module has an unknown status')
    if 'artifacts' in raw and not (_is_int(raw['artifacts']) and raw['artifacts'] >= 0):
        raise BuildResolveInvalid('a module has an artifact count that is not a whole number')
    if 'duration_s' in raw and not (_is_number(raw['duration_s']) and raw['duration_s'] >= 0):
        raise BuildResolveInvalid('a module has a duration that is not a number')
    reason = raw.get('reason')
    if reason is not None and not (isinstance(reason, str) and len(reason) <= BUILD_RESOLVE_MAX_TEXT):
        raise BuildResolveInvalid('a module has a reason that is not short text')
    hosts = raw.get('foreign_hosts', [])
    if not (isinstance(hosts, list) and len(hosts) <= BUILD_RESOLVE_MAX_HOSTS
            and all(isinstance(host, str) and len(host) <= 255 for host in hosts)):
        raise BuildResolveInvalid('a module has foreign_hosts that is not a short list of names')
    return path, status, reason


def _read_build_resolve(path):
    """The bytes of `path` when it is a regular file of at most BUILD_RESOLVE_MAX_BYTES, else BuildResolveInvalid.

    The file lives on a volume the sandbox (the repository's own build code) could write: a symbolic link, a pipe or a
    device in its place must not make this read follow it or block. O_NOFOLLOW + O_NONBLOCK, then fstat on the open
    descriptor."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
    except OSError as exc:
        raise BuildResolveInvalid(f'it cannot be opened ({exc.strerror or type(exc).__name__})') from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BuildResolveInvalid('it is not a regular file')
        data = b''
        while len(data) <= BUILD_RESOLVE_MAX_BYTES:
            chunk = os.read(fd, BUILD_RESOLVE_MAX_BYTES + 1 - len(data))
            if not chunk:
                break
            data += chunk
    except OSError as exc:
        raise BuildResolveInvalid(f'it cannot be read ({exc.strerror or type(exc).__name__})') from exc
    finally:
        os.close(fd)
    if len(data) > BUILD_RESOLVE_MAX_BYTES:
        raise BuildResolveInvalid(f'it is larger than {BUILD_RESOLVE_MAX_BYTES} bytes')
    return data


def _refuse_json_constant(name):
    raise ValueError(f'{name} is not JSON')


def build_resolution(path=None, scanner='Dependency-Check'):
    """What the build sandbox resolved, or None when this Job has no sandbox (no file: nothing changes).

    `scanner` names the scanner the answer is for: only the modules of its tools (BUILD_CONSUMED_TOOLS) are counted and
    its name is in the texts. The schema is checked for every module whatever its tool.

    Returns `{'resolved': n, 'failed': m, 'refusal': message-or-None, 'summary': {'resolved': n, 'failed': m} or None}`.
    `failed` counts every module that is not `resolved` (failed, timed_out, refused). `refusal` is the text for a scan
    that must not start: no module was resolved, the file lists none (its top-level `reason` is named when the whole
    workspace was refused), or the file does not match the schema (fail
    closed, with its own text). `summary` is what the task meta records as `build_resolution_summary`; a file that
    could not be read has none."""
    path = path or BUILD_RESOLVE_PATH
    if not os.path.lexists(path):
        return None
    try:
        data = _read_build_resolve(path)
        try:
            document = json.loads(data.decode('utf-8'), parse_constant=_refuse_json_constant)
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise BuildResolveInvalid('it is not valid JSON') from exc
        if not isinstance(document, dict) or not _is_int(document.get('schema')) or document['schema'] != 1:
            raise BuildResolveInvalid('its schema is not 1')
        _assert_encodable(document)
        raw_modules = document.get('modules')
        if not isinstance(raw_modules, list) or len(raw_modules) > BUILD_RESOLVE_MAX_MODULES:
            raise BuildResolveInvalid('its modules are not a list of at most %d' % BUILD_RESOLVE_MAX_MODULES)
        modules = [_build_module(raw) for raw in raw_modules]
        top_status, top_reason = document.get('status'), document.get('reason')
        if top_status is not None and top_status != 'refused':
            raise BuildResolveInvalid('its top-level status is not "refused"')
        if top_reason is not None and not (isinstance(top_reason, str) and len(top_reason) <= BUILD_RESOLVE_MAX_TEXT):
            raise BuildResolveInvalid('its top-level reason is not short text')
        if top_status is not None and modules:
            raise BuildResolveInvalid('it is refused as a whole but lists modules')
    except BuildResolveInvalid as exc:
        return {'resolved': 0, 'failed': 0, 'summary': None,
                'refusal': f'the build sandbox result {os.path.basename(path)} was not used because {exc}: the '
                           f'dependencies were not resolved, so {scanner} was not started'}
    tools = BUILD_CONSUMED_TOOLS.get(scanner, BUILD_MODULE_TOOLS)
    modules = [module for module, raw in zip(modules, raw_modules) if raw.get('tool') in tools]
    resolved = sum(1 for _, status, _ in modules if status == 'resolved')
    failed = len(modules) - resolved
    result = {'resolved': resolved, 'failed': failed, 'refusal': None,
              'summary': {'resolved': resolved, 'failed': failed},
              # The bytes that passed the checks above (and only those): `copy_build_resolution` hands them to the uploader.
              'raw': data}
    if resolved == 0:
        if modules:
            first_path, first_status, first_reason = next((m for m in modules if m[1] != 'resolved'), modules[0])
            why = ' '.join(str(first_reason or first_status).split())[:BUILD_REASON_CHARS]
            detail = f'{failed} of {len(modules)} modules failed; first: {first_path[:60]}: {why}'
        elif top_reason:
            detail = ' '.join(top_reason.split())[:BUILD_REASON_CHARS]
        else:
            detail = 'it lists no module'
        result['refusal'] = f'the build sandbox resolved no module ({detail}): {scanner} was not started'
    return result


#: Where the uploader looks for the sandbox's result: the Dependency-Check task's `build_resolution` report path
#: (`k8s_scan_job_service.report_path_for`), next to the task's other report files.
BUILD_RESOLUTION_REPORT_NAME = 'dependency-check--build-resolution.json'
#: The same for the Trivy task of a Job whose sandbox restored .NET projects (MS-07N, `report_path_for(task,
#: 'build_resolution')` for the scanner `Trivy`).
BUILD_RESOLUTION_REPORT_NAMES = {'Dependency-Check': BUILD_RESOLUTION_REPORT_NAME,
                                 'Trivy': 'trivy--build-resolution.json'}


def copy_build_resolution(build, reports_dir, scanner='Dependency-Check'):
    """Put a valid `resolve.json` where the uploader reads the task's `build_resolution` report.

    Only the bytes `build_resolution` accepted are written, so a file that failed its checks (and made the scan fail
    closed) is never sent to the application. Returns the path written, or None when there was nothing valid to copy."""
    if not build or build.get('raw') is None:
        return None
    destination = os.path.join(reports_dir, BUILD_RESOLUTION_REPORT_NAMES[scanner])
    temporary = f'{destination}.{os.getpid()}.tmp'
    try:
        with open(temporary, 'wb') as handle:
            handle.write(build['raw'])
        os.replace(temporary, destination)
    except OSError as exc:        # the uploader then has no resolution to send; the scan's own outcome is unchanged
        print(f'run-scanner: the build sandbox result could not be copied for the uploader: {exc.__class__.__name__}',
              file=sys.stderr, flush=True)
        try:
            os.remove(temporary)
        except OSError:
            pass
        return None
    return destination


def stage_build_lock_files(deps_root, staging):
    """Copy every packages.lock.json under `deps_root` to the same relative path under `staging`; the number copied.

    Only the lock files: the deps directory of a Job that also ran Maven holds jars, which are Dependency-Check's. The
    files were written by code the repository controls, so no symlink is followed (a directory or a file), only regular
    files of at most BUILD_DEPS_MAX_LOCK_BYTES are read, and at most BUILD_DEPS_MAX_LOCK_FILES of them."""
    copied = 0
    for directory, dirnames, filenames in os.walk(deps_root, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if not os.path.islink(os.path.join(directory, name)))
        if 'packages.lock.json' not in filenames:
            continue
        if copied >= BUILD_DEPS_MAX_LOCK_FILES:
            break
        path = os.path.join(directory, 'packages.lock.json')
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            continue
        with os.fdopen(descriptor, 'rb') as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                continue
            data = handle.read(BUILD_DEPS_MAX_LOCK_BYTES + 1)
        if len(data) > BUILD_DEPS_MAX_LOCK_BYTES:
            continue
        relative = os.path.relpath(directory, deps_root)
        target = os.path.normpath(os.path.join(staging, relative))
        os.makedirs(target, exist_ok=True)
        with open(os.path.join(target, 'packages.lock.json'), 'wb') as handle:
            handle.write(data)
        copied += 1
    return copied


def _with_output_and_target(argv, output, target):
    """The Trivy arguments with --output replaced and the source target(s) replaced by `target`."""
    result, skip = [], False
    for i, arg in enumerate(argv):
        if skip:
            skip = False
            continue
        if arg == '--output' and i + 1 < len(argv):
            result += ['--output', output]
            skip = True
        elif arg.startswith('--output='):
            result.append(f'--output={output}')
        elif arg == SOURCE_PATH or arg.startswith(SOURCE_PATH + '/'):
            continue
        else:
            result.append(arg)
    return result + [target]


def _join_target(prefix, target):
    """A Result's Target under `prefix`; with no prefix it is left as Trivy wrote it."""
    if not prefix:
        return target
    return f"{prefix.rstrip('/')}/{target.lstrip('/')}" if target else prefix


def trivy_source_targets(scanner_argv):
    """The `/workspace/src...` targets that end a `trivy fs` argument list (`_trivy_argv` puts them last), without
    repeats, in order. Empty for anything else (Trivy Image takes an image reference)."""
    if not scanner_argv or scanner_argv[0] != 'fs':
        return []
    found = []
    for arg in reversed(scanner_argv):
        if arg != SOURCE_PATH and not arg.startswith(SOURCE_PATH + '/'):
            break
        found.append(arg)
    return list(dict.fromkeys(reversed(found)))


def merge_trivy_target_reports(outputs, report_path):
    """One report at `report_path` from the per-target reports `outputs` ([(path, scope target)]), each Result's Target
    under its scope path (`a/b/pom.xml`: two paths may each have a `pom.xml`). The first report supplies the rest of the
    document; written atomically, so a report that cannot be merged leaves no partial file."""
    merged = None
    for path, target in outputs:
        with open(path, encoding='utf-8') as handle:
            report = json.load(handle)
        if not isinstance(report, dict):
            raise ValueError('a Trivy report is not a JSON object')
        results = report.get('Results') or []
        if not isinstance(results, list):
            raise ValueError('a Trivy report has Results that are not a list')
        prefix = os.path.relpath(target, SOURCE_PATH) if target != SOURCE_PATH else ''
        for result in results:
            if not isinstance(result, dict):
                raise ValueError('a Trivy result is not an object')
            result['Target'] = _join_target(prefix, str(result.get('Target') or ''))
        if merged is None:
            merged = report
            if 'ArtifactName' in merged:
                merged['ArtifactName'] = SOURCE_PATH
            merged['Results'] = list(results)
        else:
            merged['Results'].extend(results)
    temporary = f'{report_path}.{os.getpid()}.merge'
    with open(temporary, 'w', encoding='utf-8') as handle:
        json.dump(merged, handle)
    os.replace(temporary, report_path)


def run_trivy_sources(binary, scanner_argv, report_path):
    """`trivy fs` over the scope; (exit code, stderr tail) like `run_scanner_process` (MS-TRIVY-01). `trivy fs` takes one
    target ("multiple targets cannot be specified", verified in Trivy 0.77.0 `pkg/commands/app.go`), so a scope with several paths is one pass per path, each with the
    first run's flags and its own output, merged into the one report the uploader reads. One target (or Trivy Image, which
    takes an image) is the plain run, argument for argument. The first failing pass is the task's exit code and tail, as a
    single failed run would be, and no report is written; a merge that fails is TRIVY_TARGETS_FAILED."""
    targets = trivy_source_targets(scanner_argv)
    if len(targets) < 2:
        return run_scanner_process([binary, *scanner_argv])
    staging = tempfile.mkdtemp(prefix='secops-trivy-targets-')
    try:
        outputs, warnings, tail = [], 0, b''
        for number, target in enumerate(targets):
            output = os.path.join(staging, f'{number}.json')
            rc, tail = run_scanner_process([binary, *_with_output_and_target(scanner_argv, output, target)])
            warnings += getattr(tail, 'maven_version_warnings', 0)
            if rc != 0:
                break
            outputs.append((output, target))
        if rc == 0:
            try:
                merge_trivy_target_reports(outputs, report_path)
            except (OSError, ValueError, RecursionError) as exc:
                rc = TRIVY_TARGETS_FAILED
                tail = (f'the Trivy reports of the {len(targets)} scope paths could not be merged '
                        f'({exc.__class__.__name__})').encode()
        if not isinstance(tail, StderrTail):
            tail = StderrTail(bytes(tail))
        tail.maven_version_warnings = warnings
        return rc, tail
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def merge_trivy_results(report_path, extra_path, prefix):
    """Add the Results of the report at `extra_path` to the one at `report_path`, each Target under `prefix` (the lock
    files' path in the Job: /build/deps/<project directory>/packages.lock.json, plan section 8 item 4)."""
    with open(report_path, encoding='utf-8') as handle:
        report = json.load(handle)
    with open(extra_path, encoding='utf-8') as handle:
        extra = json.load(handle)
    if not isinstance(report, dict) or not isinstance(extra, dict):
        raise ValueError('a Trivy report is not a JSON object')
    results = report.get('Results') or []
    if not isinstance(results, list):
        raise ValueError('a Trivy report has Results that are not a list')
    for result in extra.get('Results') or []:
        if not isinstance(result, dict):
            raise ValueError('a Trivy result is not an object')
        target = str(result.get('Target') or '')
        result['Target'] = _join_target(prefix, target)
        results.append(result)
    report['Results'] = results
    temporary = f'{report_path}.{os.getpid()}.merge'
    with open(temporary, 'w', encoding='utf-8') as handle:
        json.dump(report, handle)
    os.replace(temporary, report_path)


def run_trivy_with_build_deps(binary, scanner_argv, report_path, deps_root=None):
    """`trivy fs` over the source, then over the lock files the build sandbox wrote (MS-07N, 07N-3), merged into one
    report; (exit code, stderr tail) like `run_scanner_process`. `trivy fs` takes one target ("multiple targets cannot be
    specified"), hence two passes. The second reuses every flag of the first (database, cache, offline, config), with its
    own output, and its target is a copy of the lock files alone (a Job that also ran Maven has jars in deps, which are
    Dependency-Check's); each Target is then written under `deps_root` (/build/deps/<project directory>/...). Its failure, or a report that
    cannot be merged, is TRIVY_BUILD_DEPS_FAILED: a report without the .NET projects must not read as complete. No lock
    file at all is not a failure of this step: the build resolution says why (a gate already stopped the scan when the
    application asked for one)."""
    rc, stderr_tail = run_trivy_sources(binary, scanner_argv, report_path)
    if rc != 0:
        return rc, stderr_tail
    staging = tempfile.mkdtemp(prefix='secops-build-deps-')
    try:
        try:
            copied = stage_build_lock_files(deps_root or BUILD_DEPS_PATH, staging)
        except OSError as exc:
            return TRIVY_BUILD_DEPS_FAILED, (f'the lock files of the build sandbox could not be read '
                                             f'({exc.__class__.__name__})').encode()
        if not copied:
            print('run-scanner: the build sandbox left no packages.lock.json; Trivy scanned the source only',
                  file=sys.stderr, flush=True)
            return rc, stderr_tail
        extra = f'{staging}.trivy.json'          # next to the staged files, not among them (they are the scan target)
        rc_deps, tail_deps = run_scanner_process([binary, *_with_output_and_target(scanner_argv, extra, staging)])
        if rc_deps != 0:
            text = bytes(tail_deps)[-200:].decode('utf-8', errors='replace')
            return TRIVY_BUILD_DEPS_FAILED, (f'the Trivy scan of the {copied} lock file(s) the build sandbox wrote '
                                             f'exited with {rc_deps}: {text}').encode()
        try:
            merge_trivy_results(report_path, extra, deps_root or BUILD_DEPS_PATH)
        except (OSError, ValueError, RecursionError) as exc:
            return TRIVY_BUILD_DEPS_FAILED, (f'the Trivy report of the build sandbox lock files could not be merged '
                                             f'({exc.__class__.__name__})').encode()
        print(f'run-scanner: Trivy also scanned {copied} lock file(s) the build sandbox wrote', file=sys.stderr,
              flush=True)
        return rc, stderr_tail
    finally:
        shutil.rmtree(staging, ignore_errors=True)
        try:
            os.remove(f'{staging}.trivy.json')
        except OSError:
            pass


#: AIR-08: the open-licensed rules this image carries, and their manifest (scan-runner/rules/ in the repository).
BUNDLED_RULES_PATH = '/opt/scan-runner/rules/bundled'
BUNDLED_MANIFEST = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'rules', 'bundled-rules.json')


def _bundled_version():
    try:
        with open(BUNDLED_MANIFEST, encoding='utf-8') as handle:
            return json.load(handle).get('version') or 'unknown'
    except (OSError, ValueError):
        return 'unknown'


def semgrep_ruleset_version(scanner_argv, environ):
    """What `task.ruleset_version` records for a Semgrep run (AIR-04, AIR-08).

    Local rules (every --config is a path): a digest of the files, so two runs with the same rules say so. Registry
    packs: their names and the Semgrep version, the most that is known about rules fetched at scan time. With the
    bundled open rules among them, `bundled@<manifest version>` comes first and the other sources follow after `+`
    (the callback keeps 100 characters); without them the value is what AIR-04 wrote.
    """
    configs = [scanner_argv[i + 1] for i, arg in enumerate(scanner_argv[:-1]) if arg == '--config']
    if BUNDLED_RULES_PATH in configs:
        others = [config for config in configs if config != BUNDLED_RULES_PATH]
        parts = [f'bundled@{_bundled_version()}']
        if others:
            parts.append(semgrep_ruleset_version([arg for config in others for arg in ('--config', config)], environ))
        return '+'.join(parts)
    if configs and all(config.startswith('/') for config in configs):
        return _rules_digest(configs)
    return ','.join(configs) + '@semgrep-' + environ.get('SEMGREP_VERSION', 'unknown')


def _https_origin(uri):
    """`https://host[:port]` of an https address (the host in lower case), or None."""
    try:
        parts = urllib.parse.urlsplit(uri)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() != 'https' or not host or parts.username or parts.password:
        return None
    host = host.lower()
    if ':' in host:
        host = f'[{host}]'
    return f'https://{host}' + (f':{port}' if port else '')


#: RUNNER-01 part 2.2: the environment variables the in-process executor passes the clone token to `checkout` and the
#: job token to `upload-report` in (runner_agent/executors/in_process.py names the same two; a test keeps them equal).
#: Each is set only in the environment of the step that owns the credential; the Kubernetes Job path sets neither and
#: still reads the files its flags name.
CLONE_TOKEN_ENV = 'RUNNER_CLONE_TOKEN'
CALLBACK_TOKEN_ENV = 'RUNNER_CALLBACK_TOKEN'


#: MS-PUBLIC-01 review: what the arguments of a clone without a credential must look like before git sees them. The
#: dashboard checks all of it when the scan is queued; this is the runner's own boundary (a job answer is not trusted
#: to be the dashboard's).
_ANONYMOUS_COMMIT = re.compile(r'[0-9a-fA-F]{40}([0-9a-fA-F]{24})?')


def _anonymous_arguments_refusal(args):
    """Why the arguments of a clone without a credential are refused, or None: an `https://` address with a host and
    no user part, no white space or control character anywhere, a ref that is not an option, a numeric depth and a
    full commit SHA."""
    for value in (args.uri, args.ref, args.depth, args.commit):
        if not value or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
            return 'an argument is empty or holds white space'
    if _https_origin(args.uri) is None:
        return 'the address is not an https:// address of a host'
    if args.ref.startswith('-'):
        return 'the ref starts with a dash'
    if not args.depth.isascii() or not args.depth.isdigit() or int(args.depth) < 1:
        return 'the depth is not a number'
    if not _ANONYMOUS_COMMIT.fullmatch(args.commit):
        return 'the commit is not a full SHA'
    return None


def _anonymous_checkout(args, destination, env):
    """MS-PUBLIC-01 part B: the clone of a public repository without a credential (the dashboard sends no token only
    for a repository on one of its two public hosts, with `MANUAL_SCAN_PUBLIC_CLONE_ENABLED` on, and says so with
    `--anonymous`).

    No askpass at all: git asks nothing of a public repository, and with prompts off a private one fails at once
    instead of being answered with an empty password. git may speak https only and follows no redirect (a 301 to
    another host is not followed; the owner of a renamed repository writes the new address). It reads no
    configuration but the one line given here: not the image's (`GIT_CONFIG_NOSYSTEM`), not the step user's
    (`GIT_CONFIG_GLOBAL`), so no `url.<base>.insteadOf`, header or credential helper of either applies. The address
    comes after `--` and the arguments are checked first (`_anonymous_arguments_refusal`). Nothing the remote said
    reaches the scan log: git's own output (its `remote:` lines are the other server's text) is dropped and one fixed
    line says what happened. The token and bearer branches of `checkout` do not come through here."""
    refusal = _anonymous_arguments_refusal(args)
    if refusal:
        print(f'checkout: nothing was cloned without a credential: {refusal}', flush=True)
        return 2
    for name in [key for key in env if key.startswith('GIT_CONFIG')] + [
            'GIT_ASKPASS', 'SSH_ASKPASS', 'GIT_TEMPLATE_DIR', 'GIT_ALTERNATE_OBJECT_DIRECTORIES']:
        env.pop(name, None)
    env.update(GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='https', GIT_CONFIG_NOSYSTEM='1',
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_COUNT='1',
               GIT_CONFIG_KEY_0='http.followRedirects', GIT_CONFIG_VALUE_0='false')
    quiet = {'env': env, 'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL}
    rc = subprocess.run(['git', 'clone', '--depth', args.depth, '--no-single-branch',
                         '--branch', args.ref, '--', args.uri, destination], **quiet).returncode
    if not rc:
        rc = subprocess.run(['git', '-C', destination, 'checkout', '--detach', args.commit], **quiet).returncode
    if rc:
        print(f'checkout: the repository could not be cloned without a credential (git exit {rc})', flush=True)
    else:
        print('checkout: the repository was cloned without a credential', flush=True)
    return rc


def checkout(argv):
    # MS-PUBLIC-01 review: no abbreviated option. The in-process executor reads `--uri` for its address guard, so
    # `--ur <other address>` must not be read as the address here.
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--uri', required=True)
    parser.add_argument('--ref', required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--destination', required=True)
    parser.add_argument('--credential-file', required=True)
    parser.add_argument('--depth', default='1')
    # INTG-03 D9: the user name git sends with the token. The dashboard passes it only when it is not `oauth2`
    # (GitHub: `x-access-token`), so a GitLab Job runs on an image older than this flag.
    parser.add_argument('--username', default='oauth2')
    # INTG-07 part C (D12): `bearer` sends the token as an `Authorization: Bearer` header (an Azure DevOps Microsoft
    # Entra access token is no password). The dashboard passes it only for bearer, so a basic Job runs on an image
    # older than this flag.
    parser.add_argument('--auth-scheme', default='basic', choices=('basic', 'bearer'))
    # MS-PUBLIC-01 review: a clone without a credential happens only when the dashboard asks for one by name. The
    # dashboard passes the flag only for such a job, so a runner image older than the flag refuses the job (an unknown
    # argument) instead of cloning without this command's protections, and every other Job's arguments are unchanged.
    parser.add_argument('--anonymous', action='store_true')
    args = parser.parse_args(argv)
    username = args.username.strip()
    if not username or any(ch.isspace() or ord(ch) < 32 for ch in username):
        parser.error('--username must be a non-empty name without spaces or control characters')
    destination = os.path.abspath(args.destination)
    os.makedirs(os.path.dirname(destination), exist_ok=True)
    env = os.environ.copy()
    # RUNNER-01 part 2.2: the in-process executor hands the token over in CLONE_TOKEN_ENV instead of a file; it wins
    # when set. git and its helpers get it only the way they always did (SCAN_RUNNER_TOKEN or the extra header).
    env_token = (env.pop(CLONE_TOKEN_ENV, None) or '').strip()
    # An anonymous clone (MANUAL_SCAN_PUBLIC_CLONE_ENABLED, MS-PUBLIC-01) has no token: the dashboard leaves the Secret's `token`
    # key out, so the file --credential-file names is not mounted, and passes `--anonymous`. A missing file is an empty
    # token; any other read error (a directory, a permission) is a broken mount and still fails.
    if env_token:
        token = env_token
    else:
        try:
            token = open(args.credential_file, encoding='utf-8').read().strip()
        except FileNotFoundError:
            token = ''
    if args.anonymous:
        if token or args.auth_scheme == 'bearer':
            # Never both: a credential is not sent to a host the dashboard named as one it has no connection for.
            print('checkout: --anonymous was given together with a credential; nothing was cloned', flush=True)
            return 2
        return _anonymous_checkout(args, destination, env)
    if not token and args.auth_scheme != 'bearer':
        # A missing or empty token without `--anonymous` is a broken credential mount (or a job answer that names no
        # token), never a silent clone without a credential.
        print('checkout: no clone credential was found and the job did not ask for a clone without one; nothing was '
              'cloned', flush=True)
        return 2
    if args.auth_scheme == 'bearer':
        origin = _https_origin(args.uri)
        if origin is None:
            parser.error('--auth-scheme bearer needs an https:// --uri')
        if not token or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in token):
            parser.error('--auth-scheme bearer needs a one-line token in --credential-file')
        # git >= 2.31 reads configuration from GIT_CONFIG_COUNT/KEY_n/VALUE_n: the header is on no command line and
        # in no .git/config, and `http.<origin>/.extraheader` sends it to the clone address's origin only.
        for name in [key for key in env if key.startswith('GIT_CONFIG_')] + ['GIT_ASKPASS', 'SSH_ASKPASS']:
            env.pop(name, None)
        env.update(GIT_TERMINAL_PROMPT='0', GIT_CONFIG_COUNT='1', GIT_CONFIG_KEY_0=f'http.{origin}/.extraheader',
                   GIT_CONFIG_VALUE_0=f'Authorization: Bearer {token}')
        rc = subprocess.run(['git', 'clone', '--depth', args.depth, '--no-single-branch',
                             '--branch', args.ref, args.uri, destination], env=env).returncode
        if rc:
            return rc
        return subprocess.run(['git', '-C', destination, 'checkout', '--detach', args.commit],
                              env=env).returncode
    askpass = '/tmp/scan-runner-askpass'
    with open(askpass, 'w', encoding='utf-8') as handle:
        # The name and the token come from the environment, never from the script's text: neither is ever quoted
        # into shell code.
        handle.write(
            '#!/bin/sh\n'
            'case "$1" in\n'
            '  *sername*) printf "%s\\n" "$SCAN_RUNNER_USERNAME" ;;\n'
            '  *) printf "%s\\n" "$SCAN_RUNNER_TOKEN" ;;\n'
            'esac\n')
    os.chmod(askpass, 0o700)
    env.update(GIT_TERMINAL_PROMPT='0', GIT_ASKPASS=askpass, SCAN_RUNNER_TOKEN=token,
               SCAN_RUNNER_USERNAME=username)
    try:
        rc = subprocess.run(['git', 'clone', '--depth', args.depth, '--no-single-branch',
                             '--branch', args.ref, args.uri, destination], env=env).returncode
        if rc:
            return rc
        rc = subprocess.run(['git', '-C', destination, 'checkout', '--detach', args.commit],
                            env=env).returncode
        return rc
    finally:
        try:
            os.remove(askpass)
        except FileNotFoundError:
            pass


#: INT-09-MVN-SEEDS: where a Trivy filesystem scan's checked-out repository is, pinned equal to
#: `services/k8s_scan_job_service.SOURCE_PATH` by a test (the runner image holds none of the application's code).
SOURCE_PATH = '/workspace/src'
#: The most `pom.xml` files read in all (then the walk stops: the list it feeds is a hint, not an inventory), how far below
#: a target it looks, and the directories it never enters (hidden ones, a Maven `target`, `node_modules`, `build`).
MAVEN_POM_FILES_MAX = 200
MAVEN_WALK_DEPTH_MAX = 12
MAVEN_WALK_SKIP_DIRS = frozenset({'target', 'node_modules', 'build'})
#: At most this many `groupId:artifactId:version` labels travel (task meta `maven_missing_parents`, upload field of the
#: same name; `maven_missing_parents_total` carries the full number). A label is at most 503 characters (the updater's
#: coordinate rule: 200 + 200 + 100 and two colons), so the field stays far below 16 KiB.
MAVEN_MISSING_PARENTS_MAX = 20
MAVEN_LABEL_MAX_CHARS = 503


def maven_repository_root(environ):
    """Trivy's local Maven repository: `$HOME/.m2/repository` (`/tmp/.m2/repository` in the Job, where the scanner
    database volume's `maven` link is mounted, services/k8s_scan_job_service.TRIVY_MAVEN_REPOSITORY_PATH)."""
    return os.path.join(environ.get('HOME') or os.path.expanduser('~'), '.m2', 'repository')


def _load_scanner_data_update():
    """scanner_data_update.py next to this file, loaded by path (it is a command of this image, not a package)."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'scanner_data_update.py')
    spec = importlib.util.spec_from_file_location('scanner_data_update', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def maven_scan_targets(scanner_argv):
    """The scope targets of a Trivy filesystem scan: the arguments that are the checked-out repository or a path in it
    (`_trivy_argv` puts them last; `--output`, `--cache-dir` and `--skip-dirs` values lie elsewhere). None: the current
    directory, which is the repository in the Job."""
    prefix = SOURCE_PATH + '/'
    found = [arg for arg in scanner_argv if arg == SOURCE_PATH or arg.startswith(prefix)]
    return found or ['.']


def _read_poms(targets, sdu):
    """The parsed `pom.xml` files under `targets`, bounded: no symlink followed (a target, a directory or a file), no hidden or
    build directory, at most MAVEN_WALK_DEPTH_MAX levels below a target and MAVEN_POM_FILES_MAX files in all, each at
    most MAVEN_MAX_POM_BYTES, none that parse_pom refuses (a DTD or entity, not UTF-8, not well formed). An OSError ends
    the walk with what it has."""
    poms, seen, opened = [], set(), 0
    source_real = os.path.realpath(SOURCE_PATH)
    try:
        for target in targets:
            # os.walk(followlinks=False) still follows a symlink at `top`: refuse a target that is one, or that
            # resolves outside the checked-out source tree. Only the class of the refusal is logged.
            if os.path.islink(target):
                print('run-scanner: maven seeds: a scope target that is a symlink was skipped', file=sys.stderr, flush=True)
                continue
            target_real = os.path.realpath(target)
            if target_real != source_real and not target_real.startswith(source_real + os.sep):
                print('run-scanner: maven seeds: a scope target outside the source tree was skipped',
                      file=sys.stderr, flush=True)
                continue
            for directory, dirnames, filenames in os.walk(target, followlinks=False):
                depth = 0 if directory == target else os.path.relpath(directory, target).count(os.sep) + 1
                dirnames[:] = sorted(name for name in dirnames
                                     if not name.startswith('.') and name not in MAVEN_WALK_SKIP_DIRS
                                     and not os.path.islink(os.path.join(directory, name)))
                if depth >= MAVEN_WALK_DEPTH_MAX:
                    dirnames[:] = []
                if 'pom.xml' not in filenames:
                    continue
                path = os.path.join(directory, 'pom.xml')
                real = os.path.realpath(path)
                if real in seen or os.path.islink(path) or not stat.S_ISREG(os.lstat(path).st_mode):
                    continue
                seen.add(real)
                if opened >= MAVEN_POM_FILES_MAX:
                    return poms
                opened += 1
                descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(descriptor, 'rb') as handle:
                    data = handle.read(sdu.MAVEN_MAX_POM_BYTES + 1)
                try:
                    poms.append(sdu.parse_pom(data))
                except sdu.PomRefused:
                    continue
    except OSError as exc:
        print(f'run-scanner: maven seeds: reading pom.xml files stopped early ({exc.__class__.__name__})',
              file=sys.stderr, flush=True)
    return poms


def _maven_context(raw, ancestors):
    """The properties `${...}` in `raw` resolves against, as PomResolver._build builds them: the in-repository ancestors'
    properties (the farthest first) under this POM's own, and `project.*`, `pom.*`, `parent.*` for its coordinates."""
    properties = {}
    for ancestor in reversed(ancestors):
        properties.update(ancestor.properties)
    properties.update(raw.properties)
    context = dict(properties)
    own = {'groupId': raw.group or (raw.parent[0] if raw.parent else None), 'artifactId': raw.artifact,
           'version': raw.version or (raw.parent[2] if raw.parent else None)}
    for prefix in ('', 'pom.', 'project.'):
        context.update({prefix + name: value for name, value in own.items() if value})
    if raw.parent is not None:
        for prefix in ('parent.', 'project.parent.'):
            context.update({prefix + name: value
                            for name, value in zip(('groupId', 'artifactId', 'version'), raw.parent) if value})
    return context


def _own_coordinate(context, sdu):
    """A POM's own coordinate in `context`, or None when it is not a plain one."""
    return sdu.maven_coordinate(*(sdu._interpolate(context.get(name), context)
                                  for name in ('groupId', 'artifactId', 'version')))


def maven_missing_parents(targets, repository_root, sdu):
    """The parent POMs and imported BOMs the repository under `targets` declares, that the Maven repository at
    `repository_root` does not hold: `(labels, total)`, the labels `groupId:artifactId:version`, sorted, unique, the first
    MAVEN_MISSING_PARENTS_MAX of them, `total` their full number.

    First level only (the updater fetches a seed's whole chain itself). A coordinate that is one of the repository's own
    POMs is not missing anywhere; one that is not a plain coordinate after the `${...}` of its POM and of its in-repository
    ancestors are replaced is dropped (and counted in the container log, never sent). Nothing here is a request, a shell
    argument or a write: a coordinate only becomes a path under `repository_root` after sdu.maven_coordinate accepted it."""
    records = []
    for raw in _read_poms(targets, sdu):
        # A POM is found as somebody's parent by its coordinate in its own properties (a `${revision}` it defines itself).
        parent = None
        if raw.parent is not None:
            parent = sdu.maven_coordinate(*(sdu._interpolate(value, raw.properties) for value in raw.parent))
        records.append({'raw': raw, 'parent': parent, 'own': _own_coordinate(_maven_context(raw, []), sdu)})
    by_coordinate = {record['own']: record for record in records if record['own'] is not None}
    repository_own, contexts = set(by_coordinate), []
    for record in records:
        ancestors, seen, current = [], {id(record)}, record
        while current['parent'] is not None and len(ancestors) < sdu.MAVEN_MAX_PARENT_DEPTH:
            ancestor = by_coordinate.get(current['parent'])
            if ancestor is None or id(ancestor) in seen:
                break
            seen.add(id(ancestor))
            ancestors.append(ancestor['raw'])
            current = ancestor
        context = _maven_context(record['raw'], ancestors)
        contexts.append(context)
        full = _own_coordinate(context, sdu)
        if full is not None:
            repository_own.add(full)
    candidates, dropped, example = set(), 0, None
    for record, context in zip(records, contexts):
        raw = record['raw']
        triples = [raw.parent] if raw.parent is not None else []
        triples += [(entry['group'], entry['artifact'], entry['version']) for entry in raw.management
                    if entry['scope'] == 'import' and sdu._interpolate(entry['type'], context) == 'pom']
        for triple in triples:
            interpolated = tuple(sdu._interpolate(value, context) for value in triple)
            coordinate = sdu.maven_coordinate(*interpolated)
            if coordinate is None:
                dropped += 1
                example = example or interpolated
            else:
                candidates.add(coordinate)
    if dropped:
        shown = redact(ascii(example))[:200]
        print(f'run-scanner: maven seeds: {dropped} parent or BOM coordinate(s) are not plain coordinates and were '
              f'left out (first: {shown})', file=sys.stderr, flush=True)
    missing = sorted({sdu.maven_label(coordinate) for coordinate in candidates - repository_own
                      if not os.path.isfile(os.path.join(repository_root, *sdu.maven_pom_path(coordinate).split('/')))})
    return missing[:MAVEN_MISSING_PARENTS_MAX], len(missing)


# -- Gitleaks (SCANCFG-01 phase 3) ------------------------------------------------------------------------------
#
# The application's argument list is `dir --no-banner --redact --report-format json --report-path <report> --exit-code 0
# --config /tmp/gitleaks-secops.toml <target>` (`services/k8s_scan_job_service._gitleaks_argv`), and run-scanner's own
# flags `--gitleaks-exclude-dir=NAME` / `--gitleaks-exclude-file=GLOB` carry the exclusions. This file writes the
# configuration the argument list names: it extends the repository's own `.gitleaks.toml` (Gitleaks' defaults when the
# repository has none) and allowlists the excluded directory names (at any depth below the target) and file name globs,
# the same semantics as the CI template `ci-cd-templates` `common/gitleaks.yml`. The container's working directory is the
# checkout, so the target is relative to it (`.` or a scope path) and a finding's `File` is repository-relative, as the CI
# template's `gitleaks git .` writes it. The clone is `--depth 1`: there is no history, hence `dir`, not `git`.
#
# Everything here is checked again although the application checked it: the flags are in the Job manifest. The
# repository's `.gitleaks.toml` is repository content and is read as hostile: a regular file of at most
# GITLEAKS_REPO_CONFIG_MAX_BYTES, never a link; otherwise Gitleaks' defaults are used and the log says so.
#: The runner's own code when the generated configuration could not be written or its inputs were refused: Gitleaks is not
#: started, so the run cannot read as a clean scan (sentence in `scan_diagnostics_service.GITLEAKS_EXIT_CODES`).
GITLEAKS_NOT_STARTED = 78
#: Pinned equal to `services/k8s_scan_job_service.GITLEAKS_CONFIG_PATH` by a test (the image holds none of the application).
GITLEAKS_CONFIG_PATH = '/tmp/gitleaks-secops.toml'
GITLEAKS_REPO_CONFIG_NAME = '.gitleaks.toml'
GITLEAKS_REPO_CONFIG_MAX_BYTES = 256 * 1024
GITLEAKS_EXCLUDE_DIR_RE = re.compile(r'^[A-Za-z0-9._-]+$')
GITLEAKS_EXCLUDE_FILE_RE = re.compile(r'^[A-Za-z0-9._*-]+$')
GITLEAKS_EXCLUDE_MAX = 50
#: Always allowlisted (organizer decision 2026-10-23, SCANCFG-01 phase 2): a `dir` scan must not read the clone's `.git`
#: directory (packed objects, the remote's address, hooks), nor a nested one, at any depth below the target.
GITLEAKS_GIT_DIR_PATH = r'^(?:.*/)?\.git/'


def gitleaks_exclusion_problem(items, pattern, label):
    """A sentence naming what is wrong with an exclusion list, or None. A name with no letter or digit (`..`, `*`) is
    refused: `*` alone would leave every file out and the scan would read as clean."""
    if len(items) > GITLEAKS_EXCLUDE_MAX:
        return f'more than {GITLEAKS_EXCLUDE_MAX} {label}'
    for item in items:
        if not pattern.match(item) or not re.search(r'[A-Za-z0-9]', item):
            return f'a {label[:-1]} that is not a plain name: {item[:40]!r}'
    return None


def gitleaks_glob_regex(glob):
    """A file name glob as a regular expression for one path segment: `*` is any run of characters but `/`."""
    return ''.join('[^/]*' if ch == '*' else re.escape(ch) for ch in glob)


def gitleaks_toml_string(value):
    """A TOML basic string. `json.dumps` escapes the quote, the backslash and control characters the way TOML does; the
    caller has already refused every control character and DEL, and a non-ASCII character is written as it is (a JSON
    `\\uXXXX` pair would not be valid TOML)."""
    return json.dumps(value, ensure_ascii=False)


def gitleaks_config_toml(target, exclude_dirs, exclude_files, repo_config=None):
    """The generated Gitleaks configuration. `target` is the scan target relative to the checkout (`.` or a path);
    exclusions apply below it, so a scope the user named explicitly is never excluded as a whole by its own name.
    `repo_config` is the absolute path of the repository's `.gitleaks.toml` to extend, or None for Gitleaks' defaults."""
    target = (target or '.').strip()
    while target.startswith('./'):
        target = target[2:]
    target = target.strip('/')
    prefix = '' if target in ('', '.') else re.escape(target) + '/'
    paths = [GITLEAKS_GIT_DIR_PATH]
    if exclude_dirs:
        paths.append('^' + prefix + '(?:.*/)?(?:' + '|'.join(re.escape(name) for name in exclude_dirs) + ')/')
    for glob in exclude_files:
        paths.append('^' + prefix + '(?:.*/)?' + gitleaks_glob_regex(glob) + '$')
    lines = ['# Generated by the Sabotix scan runner for this scan; the repository\'s own configuration is the',
             '# base it extends. Not a file to edit: the next scan writes it again.',
             'title = "Sabotix manual scan"', '', '[extend]']
    lines.append(f'path = {gitleaks_toml_string(repo_config)}' if repo_config else 'useDefault = true')
    lines += ['', '[[allowlists]]',
              'description = "Sabotix scan: the .git directory, excluded directories and file names"',
              'paths = [']
    lines += [f'  {gitleaks_toml_string(path)},' for path in paths]
    lines.append(']')
    return '\n'.join(lines) + '\n'


def gitleaks_repo_config(source_root=None):
    """The repository's own `.gitleaks.toml` when Gitleaks may extend it, else (None, a reason or None)."""
    path = os.path.join(source_root or SOURCE_PATH, GITLEAKS_REPO_CONFIG_NAME)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f'unreadable ({exc.__class__.__name__})'
    if not stat.S_ISREG(info.st_mode):
        return None, 'not a regular file'
    if info.st_size > GITLEAKS_REPO_CONFIG_MAX_BYTES:
        return None, f'larger than {GITLEAKS_REPO_CONFIG_MAX_BYTES} bytes'
    return path, None


def gitleaks_prepare(scanner_argv, exclude_dirs, exclude_files, source_root=None, honor_repo_config=True):
    """Writes the generated configuration. None when Gitleaks may start, else ('', a sentence): the same shape as the
    other scanners' refusals (`depcheck_prepare`, `osv_offline_prepare`). `honor_repo_config` False (run-scanner's
    `--gitleaks-no-repo-config`, a scan definition's `honor_repo_config`): Gitleaks' defaults, whatever the repository
    holds."""
    exclude_dirs = list(dict.fromkeys(exclude_dirs or ()))
    exclude_files = list(dict.fromkeys(exclude_files or ()))
    for items, pattern, label in ((exclude_dirs, GITLEAKS_EXCLUDE_DIR_RE, 'directory names'),
                                  (exclude_files, GITLEAKS_EXCLUDE_FILE_RE, 'file name patterns')):
        problem = gitleaks_exclusion_problem(items, pattern, label)
        if problem:
            return '', f'the exclusions were refused ({problem})'
    if '--config' not in scanner_argv or scanner_argv.index('--config') + 1 >= len(scanner_argv) \
            or scanner_argv[scanner_argv.index('--config') + 1] != GITLEAKS_CONFIG_PATH:
        return '', f'the argument list does not name the generated configuration {GITLEAKS_CONFIG_PATH}'
    target = scanner_argv[-1] if scanner_argv else ''
    if (not target or target.startswith('/') or '..' in target.split('/')
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in target)):
        return '', 'the scan target is not a path inside the checkout'
    if honor_repo_config:
        repo_config, why = gitleaks_repo_config(source_root)
    else:
        repo_config, why = None, None
        print(f'run-scanner: the scan definition does not extend the repository\'s {GITLEAKS_REPO_CONFIG_NAME}: '
              'Gitleaks\' default rules are used', file=sys.stderr, flush=True)
    if why:
        print(f'run-scanner: the repository\'s {GITLEAKS_REPO_CONFIG_NAME} is {why}: Gitleaks\' default rules are used',
              file=sys.stderr, flush=True)
    try:
        text = gitleaks_config_toml(target, exclude_dirs, exclude_files, repo_config)
        with open(GITLEAKS_CONFIG_PATH, 'w', encoding='utf-8') as handle:
            handle.write(text)
    except OSError as exc:
        return '', f'the configuration could not be written ({exc.__class__.__name__})'
    return None


# -- ZAP (DAST-20-B) ----------------------------------------------------------------------------------------------
#
# A DAST job's ZAP container runs this file from the read-only `runner-tools` copy, with the ZAP image's own Python
# (standard library only, as everywhere here). run-scanner checks that the target answers, writes the scan hook, runs
# zap-baseline.py (passive) or zap-full-scan.py (active) with the argument list the application built, and copies the
# XML report, the HTML report and the visited-URL list out of /zap/wrk to the paths the uploader sends. Plan:
# internal plan DAST-20, sections 2.2 and 2.3.

#: Nothing was scanned: the target did not answer within ZAP_WAIT_SECONDS (services/scan_diagnostics_service.ZAP_EXIT_CODES).
ZAP_NOT_STARTED = 78
#: ZAP's own failure code; also what a run that exited 0, 1 or 2 without writing its report is recorded as.
ZAP_FAILED = 3
ZAP_COMPLETED_EXIT_CODES = (0, 1, 2)
#: The reachability check (plan 2.3): constants, not settings (the no-idle-settings rule).
ZAP_WAIT_SECONDS = 120
ZAP_CONNECT_TIMEOUT_SECONDS = 5
ZAP_READ_TIMEOUT_SECONDS = 20
ZAP_RETRY_SECONDS = 5
ZAP_WORK_DIR = '/zap/wrk'
ZAP_HOME_DIR = '/zap'
ZAP_SCRIPTS = ('zap-baseline.py', 'zap-full-scan.py', 'zap-api-scan.py')
ZAP_HOOK_NAME = 'secops-zap-hook.py'
ZAP_VISITS_NAME = 'zap-urls.txt'
ZAP_STAGE_MARKER = 'SECOPS_STAGE'
#: The scan hook, by name for zap-baseline.py / zap-full-scan.py (zap_common.trigger_hook: a hook that returns None
#: changes nothing). `zap_started` marks the scan stage; `zap_pre_shutdown` marks the report stage and asks the running
#: ZAP for the URLs it accessed (DAST-13's `core.urls`), writing the list only after the call succeeded, so a failed call
#: leaves no file rather than an empty one. Its message names the exception class, never a URL.
ZAP_HOOK_SOURCE = '''# Written by the Sabotix scan runner (DAST-20-B), next to the reports (/zap/wrk).
import os


def _stage(name):
    print('SECOPS_STAGE ' + name, flush=True)


def _here():
    # zap_common runs this file through SourceFileLoader.exec_module on a bare ModuleType, which sets no __file__;
    # the code object still carries the file's path.
    return os.path.dirname(os.path.abspath(_here.__code__.co_filename))


def zap_started(*args, **kwargs):
    _stage('scan')


def zap_pre_shutdown(zap, *args, **kwargs):
    _stage('report')
    try:
        text = ''.join(url + chr(10) for url in zap.core.urls())
        with open(os.path.join(_here(), 'zap-urls.txt'), 'w') as handle:
            handle.write(text)
    except Exception as exc:
        print('The visited-URL list was not written (%s).' % exc.__class__.__name__, flush=True)
'''
#: `zap.sh -version` prints the version alone on a line; its first line names the Java version ("Found Java version
#: 17.0.17"), which is all a run that cannot take ZAP's home (the scan's daemon still shutting down) prints.
_ZAP_VERSION = re.compile(r'^(\d+\.\d+\.\d+)$', re.MULTILINE)
#: The XML report's root element carries the version of the ZAP that wrote it.
_ZAP_REPORT_VERSION = re.compile(r'<OWASPZAPReport\b[^>]*\sversion="(\d+\.\d+\.\d+)"')


def zap_stage(name):
    """A fixed marker the scan page's stage rail reads from the container log (`SECOPS_STAGE <name>`)."""
    print(f'{ZAP_STAGE_MARKER} {name}', flush=True)


def zap_target(scanner_argv):
    """The `-t` value of ZAP's argument list, or None."""
    for index, value in enumerate(scanner_argv[:-1]):
        if value == '-t':
            return scanner_argv[index + 1]
    return None


def zap_probe(url):
    """One GET of `url` with the standard library: 5 s to connect, 20 s to read, TLS verified, no redirect followed
    (http.client never follows one). Any HTTP answer counts, whatever its status: the question is whether the scan
    runner reaches the target, not whether the page is healthy."""
    import http.client
    import ssl
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == 'https':
        connection = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=ZAP_CONNECT_TIMEOUT_SECONDS,
                                                 context=ssl.create_default_context())
    elif parts.scheme == 'http':
        connection = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=ZAP_CONNECT_TIMEOUT_SECONDS)
    else:
        return False
    try:
        connection.connect()
        connection.sock.settimeout(ZAP_READ_TIMEOUT_SECONDS)
        connection.request('GET', parts.path or '/', headers={'User-Agent': 'SecOps-Center-DAST-reachability'})
        connection.getresponse().read(1024)
        return True
    except (OSError, http.client.HTTPException, ValueError):
        return False
    finally:
        connection.close()


def zap_reachable(url, *, probe=None, wait_seconds=ZAP_WAIT_SECONDS, sleep=time.sleep, clock=time.monotonic):
    """Whether `url` answered before `wait_seconds` passed, asking every ZAP_RETRY_SECONDS."""
    probe = probe or zap_probe
    deadline = clock() + wait_seconds
    while True:
        if probe(url):
            return True
        if clock() + ZAP_RETRY_SECONDS > deadline:
            return False
        sleep(ZAP_RETRY_SECONDS)


def zap_report_version(report_path):
    """The version on the XML report's root element (`<OWASPZAPReport ... version="2.16.1">`), or None."""
    try:
        with open(report_path, 'rb') as handle:
            head = handle.read(4096).decode('utf-8', errors='replace')
    except OSError:
        return None
    found = _ZAP_REPORT_VERSION.search(head)
    return found.group(1) if found else None


def zap_version(environ, zap_home=ZAP_HOME_DIR):
    """The ZAP version (`zap.sh -version`, the last line that is only x.y.z), or 'unknown' when the run failed or
    printed none. Bounded; a failure is not the scan's."""
    script = os.path.join(zap_home, 'zap.sh')
    if not os.path.exists(script):
        return 'unknown'
    try:
        done = subprocess.run([script, '-version'], capture_output=True, timeout=120, check=False, env=dict(environ))
    except (OSError, subprocess.SubprocessError):
        return 'unknown'
    if done.returncode != 0:
        return 'unknown'
    found = _ZAP_VERSION.findall(done.stdout.decode('utf-8', errors='replace'))
    return found[-1] if found else 'unknown'


def _zap_script(name, zap_home=ZAP_HOME_DIR):
    """The script to run: one of ZAP_SCRIPTS (anything else is refused), from the ZAP image's own directory when there."""
    if name not in ZAP_SCRIPTS:
        return None
    path = os.path.join(zap_home, name)
    return path if os.path.exists(path) else name


#: zap.sh sizes the JVM heap from cgroup v1 only; on cgroup v2 it takes a quarter of the node's memory, which can pass the
#: container's limit (DAST-20-B-F1 acceptance, follow-up 1). run-scanner writes the file zap.sh reads, from the limit.
ZAP_HEAP_PERCENT = 60
ZAP_HEAP_FLOOR_MB = 512
ZAP_CGROUP_LIMIT_FILES = ('/sys/fs/cgroup/memory.max', '/sys/fs/cgroup/memory/memory.limit_in_bytes')
#: cgroup v1 reports "no limit" as a number close to 2**63; anything above this is not a limit.
_ZAP_CGROUP_NO_LIMIT = 1 << 50


def zap_memory_limit_bytes(limit_files=ZAP_CGROUP_LIMIT_FILES):
    """The container's memory limit in bytes (cgroup v2 `memory.max`, else v1 `memory.limit_in_bytes`), or None when
    neither file holds a number ("max" on v2 and the huge v1 value both mean no limit)."""
    for path in limit_files:
        try:
            with open(path, encoding='ascii') as handle:
                text = handle.read().strip()
        except (OSError, UnicodeError):
            continue
        if text.isdigit() and 0 < int(text) < _ZAP_CGROUP_NO_LIMIT:
            return int(text)
    return None


def zap_heap_mb(limit_bytes):
    """60% of the limit in MiB, never below 512; None without a limit (ZAP decides)."""
    if not limit_bytes:
        return None
    return max(ZAP_HEAP_FLOOR_MB, limit_bytes * ZAP_HEAP_PERCENT // 100 // (1024 * 1024))


def zap_write_jvm_properties(environ, limit_files=ZAP_CGROUP_LIMIT_FILES):
    """Write `$HOME/.ZAP/.ZAP_JVM.properties` with `-Xmx<n>m`; returns n, or None when no limit is a number (nothing is
    written then, and ZAP sizes its own heap). The log line names the heap only."""
    heap = zap_heap_mb(zap_memory_limit_bytes(limit_files))
    home = environ.get('HOME')
    if heap is None or not home:
        return None
    directory = os.path.join(home, '.ZAP')
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, '.ZAP_JVM.properties'), 'w', encoding='ascii') as handle:
        handle.write(f'-Xmx{heap}m\n')
    print(f'run-scanner: ZAP heap -Xmx{heap}m', file=sys.stderr, flush=True)
    return heap


# -- DAST-20-D: the scan login (bearer token through ZAP's replacer) ---------------------------------------------------
#
# With a login, the application mounts the attempt's Secret into this container only (`--zap-login-dir`, one file per
# key) and names a check address on the target (`--zap-auth-check`). After the reachability check run-scanner asks the
# token endpoint once (client credentials, or the password grant of a scan user; TLS verified, bounded), asks the check
# address once with the token, and stops with 78 and a fixed sentence when either says no. The scan hook then asks for
# its own token inside ZAP's process, sets it as a replacer rule through ZAP's local API (`Authorization: Bearer ...`,
# only for the target's own origin) and renews it in a thread before it expires. The token and the secret are never an
# argument, a variable, a file of ours or a log line: every message names the host, a state word or an HTTP status.

ZAP_LOGIN_FILES = ('kind', 'token_url', 'client_id', 'secret', 'username', 'scope')
ZAP_LOGIN_KINDS = ('client_credentials', 'password')
#: What run-scanner reports (`manual_scan_task.dast_auth`; dast_login_service.AUTH_STATES, entry for entry).
ZAP_AUTH_YES = 'yes'
ZAP_AUTH_NOT_CHECKED = 'not_checked'
ZAP_AUTH_GRANT_REFUSED = 'grant_refused'
ZAP_AUTH_GRANT_FAILED = 'grant_failed'
ZAP_AUTH_TARGET_REFUSED = 'target_refused'
ZAP_AUTH_LOGIN_MISSING = 'login_missing'
ZAP_AUTH_STATES = (ZAP_AUTH_YES, ZAP_AUTH_NOT_CHECKED, ZAP_AUTH_GRANT_REFUSED, ZAP_AUTH_GRANT_FAILED,
                   ZAP_AUTH_TARGET_REFUSED, ZAP_AUTH_LOGIN_MISSING)
#: The fixed sentences of a refused login (the stderr tail the scan page may show; never a value).
ZAP_AUTH_SENTENCES = {
    # Never "token" followed by a long word: the log's redaction (`token <credential>`) would mask it (DAST-20-D-F1).
    ZAP_AUTH_GRANT_REFUSED: 'the identity provider refused the scan login; ZAP was not started',
    ZAP_AUTH_GRANT_FAILED: 'the scan login got no token from the identity provider; ZAP was not started',
    ZAP_AUTH_TARGET_REFUSED: 'the target did not accept the scan login at its check address; ZAP was not started',
    ZAP_AUTH_LOGIN_MISSING: 'the scan login files are missing or incomplete; ZAP was not started',
}
#: Bounds of the token endpoint's answer and of the token itself (a header value: printable ASCII, no space).
ZAP_TOKEN_MAX_BYTES = 64 * 1024
ZAP_TOKEN_MAX_CHARS = 16 * 1024
_ZAP_TOKEN = re.compile(r'[\x21-\x7e]+')
#: An answer without a usable `expires_in` is treated as five minutes; renewal at half the lifetime, never sooner than
#: 15 seconds; a failed renewal is tried again after 30 seconds. Constants, not settings.
ZAP_TOKEN_DEFAULT_LIFETIME = 300
ZAP_TOKEN_MAX_LIFETIME = 86400
ZAP_TOKEN_REFRESH_MIN_SECONDS = 15
ZAP_TOKEN_RETRY_SECONDS = 30
ZAP_REPLACER_PREFIX = 'secops-auth-'
#: Appended to ZAP_HOOK_SOURCE when the scan has a login: `zap_started` also sets the token (this file's
#: `zap_auth_start`, loaded from the read-only runner-tools copy). Filled with repr() values, never a secret.
ZAP_HOOK_AUTH_SOURCE = '''

# DAST-20-D: the scan login. The token is asked for here, inside ZAP's process, and set through ZAP's own API.
_SECOPS_RUNNER = %r
_SECOPS_LOGIN_DIR = %r
_SECOPS_ORIGIN = %r
_secops_plain_started = zap_started


def zap_started(zap, *args, **kwargs):
    _secops_plain_started()
    import importlib.util
    spec = importlib.util.spec_from_file_location('secops_scan_runner', _SECOPS_RUNNER)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    runner.zap_auth_start(zap, _SECOPS_LOGIN_DIR, _SECOPS_ORIGIN)
'''


class ZapLoginError(Exception):
    """A scan login that did not work; `state` is one of the ZAP_AUTH_* failure words. The message is fixed text."""

    def __init__(self, state):
        self.state = state
        super().__init__(ZAP_AUTH_SENTENCES.get(state, 'the scan login failed'))


def zap_login_read(directory):
    """The login files of the attempt's Secret as a dict, or `ZapLoginError(login_missing)` when a needed one is missing
    or unusable. The secret is kept byte for byte; the other values are stripped."""
    login = {}
    for name in ZAP_LOGIN_FILES:
        path = os.path.join(directory or '', name)
        try:
            with open(path, encoding='utf-8') as handle:
                text = handle.read()
        except (OSError, UnicodeError):
            continue
        login[name] = text if name == 'secret' else text.strip()
    needed = ['kind', 'token_url', 'client_id', 'secret'] + (['username'] if login.get('kind') == 'password' else [])
    if login.get('kind') not in ZAP_LOGIN_KINDS or any(not login.get(name) for name in needed):
        raise ZapLoginError(ZAP_AUTH_LOGIN_MISSING)
    if urllib.parse.urlsplit(login['token_url']).scheme != 'https':
        raise ZapLoginError(ZAP_AUTH_LOGIN_MISSING)
    return login


def zap_token_request(login):
    """`(url, form body)` of the grant: client credentials with the client secret, or the password grant of the scan
    user through a public client (the secret is the user's password)."""
    form = {'grant_type': login['kind'], 'client_id': login['client_id']}
    if login['kind'] == 'password':
        form.update(username=login['username'], password=login['secret'])
    else:
        form['client_secret'] = login['secret']
    if login.get('scope'):
        form['scope'] = login['scope']
    return login['token_url'], urllib.parse.urlencode(form).encode('ascii')


def _https_connection(parts):
    import http.client
    import ssl
    return http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=ZAP_CONNECT_TIMEOUT_SECONDS,
                                       context=ssl.create_default_context())


def zap_token_post(url, body):
    """POST the grant: https only, TLS verified, 5 s to connect, 20 s to read, no redirect followed (http.client never
    follows one, so the secret cannot be sent on to another host). `(status, body bytes)`; `ZapLoginError(grant_failed)`
    when the endpoint did not answer."""
    import http.client
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != 'https' or not parts.hostname:
        raise ZapLoginError(ZAP_AUTH_GRANT_FAILED)
    connection = _https_connection(parts)
    try:
        connection.connect()
        connection.sock.settimeout(ZAP_READ_TIMEOUT_SECONDS)
        connection.request('POST', parts.path or '/', body=body, headers={
            'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json',
            'User-Agent': 'SecOps-Center-DAST-login'})
        response = connection.getresponse()
        return response.status, response.read(ZAP_TOKEN_MAX_BYTES + 1)
    except (OSError, http.client.HTTPException, ValueError):
        raise ZapLoginError(ZAP_AUTH_GRANT_FAILED) from None
    finally:
        connection.close()


def zap_token_grant(login, post=None):
    """One grant: `(access token, lifetime in seconds)`. 400, 401 and 403 are a refusal (`grant_refused`: a wrong
    secret, user or scope); anything else that is not a 200 with a usable token is `grant_failed`."""
    url, body = zap_token_request(login)
    status, payload = (post or zap_token_post)(url, body)
    if status in (400, 401, 403):
        raise ZapLoginError(ZAP_AUTH_GRANT_REFUSED)
    if status != 200 or not payload or len(payload) > ZAP_TOKEN_MAX_BYTES:
        raise ZapLoginError(ZAP_AUTH_GRANT_FAILED)
    try:
        answer = json.loads(payload.decode('utf-8'))
    except (UnicodeError, ValueError, RecursionError):
        raise ZapLoginError(ZAP_AUTH_GRANT_FAILED) from None
    token = answer.get('access_token') if isinstance(answer, dict) else None
    if not isinstance(token, str) or len(token) > ZAP_TOKEN_MAX_CHARS or not _ZAP_TOKEN.fullmatch(token):
        raise ZapLoginError(ZAP_AUTH_GRANT_FAILED)
    lifetime = answer.get('expires_in')
    if isinstance(lifetime, str) and lifetime.isdigit():
        lifetime = int(lifetime)
    if isinstance(lifetime, bool) or not isinstance(lifetime, int) or not 1 <= lifetime <= ZAP_TOKEN_MAX_LIFETIME:
        lifetime = ZAP_TOKEN_DEFAULT_LIFETIME
    return token, lifetime


def zap_refresh_delay(lifetime):
    """Seconds until the token is renewed: half its lifetime, never sooner than 15 seconds."""
    return max(ZAP_TOKEN_REFRESH_MIN_SECONDS, int(lifetime) // 2)


def zap_origin(url):
    """`scheme://host[:port]` of an address (the default port left out), or '' when it has no host."""
    parts = urllib.parse.urlsplit(url or '')
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        return ''
    try:
        port = parts.port
    except ValueError:
        return ''
    default = 443 if parts.scheme == 'https' else 80
    return f'{parts.scheme}://{parts.hostname.lower()}' + (f':{port}' if port and port != default else '')


def zap_replacer_url_regex(origin):
    """The replacer rule's URL condition: the target's own origin (its default port written or not), any path, nothing
    else. A request to any other host or port never carries the token."""
    parts = urllib.parse.urlsplit(origin)
    default = 443 if parts.scheme == 'https' else 80
    port = parts.port or default
    port_part = f'(?::{port})?' if port == default else f':{port}'
    return '^' + re.escape(f'{parts.scheme}://{parts.hostname}') + port_part + '(?:[/?#].*)?$'


def zap_auth_probe(url, token):
    """One GET of the check address with the token: TLS verified for https, 5 s to connect, 20 s to read, no redirect
    followed. The HTTP status, or None when there was no answer."""
    import http.client
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == 'https':
        connection = _https_connection(parts)
    elif parts.scheme == 'http':
        connection = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=ZAP_CONNECT_TIMEOUT_SECONDS)
    else:
        return None
    try:
        connection.connect()
        connection.sock.settimeout(ZAP_READ_TIMEOUT_SECONDS)
        connection.request('GET', parts.path or '/', headers={'Authorization': 'Bearer ' + token,
                                                              'User-Agent': 'SecOps-Center-DAST-login-check'})
        response = connection.getresponse()
        response.read(1024)
        return response.status
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        connection.close()


def zap_login_grant(login_dir, target, check_url, *, grant=None, probe=None):
    """run-scanner's login step before ZAP starts: `(state, refusal, token)`. `refusal` is None when the scan may start
    (`yes` after a 2xx on the check address, `not_checked` without one), else the fixed sentence of the failure state.
    `token` is the grant's access token (None when refused): the caller uses it only for an API document's own fetch
    (DAST-20-E) and drops it; the hook asks for its own token inside ZAP's process."""
    try:
        login = zap_login_read(login_dir)
        token, _lifetime = zap_token_grant(login, post=grant)
    except ZapLoginError as exc:
        return exc.state, ZAP_AUTH_SENTENCES[exc.state], None
    if not check_url:
        return ZAP_AUTH_NOT_CHECKED, None, token
    if not zap_origin(check_url) or zap_origin(check_url) != zap_origin(target):
        # The application allows only an address on the target; the token goes nowhere else.
        return ZAP_AUTH_TARGET_REFUSED, ZAP_AUTH_SENTENCES[ZAP_AUTH_TARGET_REFUSED], None
    status = (probe or zap_auth_probe)(check_url, token)
    if isinstance(status, int) and 200 <= status < 300:
        return ZAP_AUTH_YES, None, token
    print(f'run-scanner: the check address answered {status if status else "nothing"} with the scan login',
          file=sys.stderr, flush=True)
    return ZAP_AUTH_TARGET_REFUSED, ZAP_AUTH_SENTENCES[ZAP_AUTH_TARGET_REFUSED], None


def zap_login_check(login_dir, target, check_url, *, grant=None, probe=None):
    """`(state, refusal)` of `zap_login_grant`: the token is used for the check and dropped."""
    state, refusal, _token = zap_login_grant(login_dir, target, check_url, grant=grant, probe=probe)
    return state, refusal


def zap_set_token(zap, origin, token, generation):
    """Add the replacer rule `secops-auth-<generation>` through ZAP's local API: the request header `Authorization`
    becomes `Bearer <token>` for the target's origin only. `ZapLoginError(grant_failed)` when ZAP refused it (an older
    API without the URL condition included: the token is never set without its scope)."""
    try:
        answer = zap.replacer.add_rule(description=f'{ZAP_REPLACER_PREFIX}{generation}', enabled='true',
                                       matchtype='REQ_HEADER', matchregex='false', matchstring='Authorization',
                                       replacement='Bearer ' + token, url=zap_replacer_url_regex(origin))
    except Exception:
        raise ZapLoginError(ZAP_AUTH_GRANT_FAILED) from None
    if str(answer).strip().upper() != 'OK':
        raise ZapLoginError(ZAP_AUTH_GRANT_FAILED)


def zap_drop_token(zap, generation):
    """Remove the replacer rule of an earlier token; best effort (a rule left behind holds an expired token)."""
    try:
        zap.replacer.remove_rule(description=f'{ZAP_REPLACER_PREFIX}{generation}')
    except Exception:
        print('run-scanner: an expired scan login rule could not be removed from ZAP', flush=True)


class ZapTokenRefresher(threading.Thread):
    """Renews the token before it expires: a new grant, the new rule added, then the old rule removed, so there is no
    moment without one. A failed renewal is tried again after ZAP_TOKEN_RETRY_SECONDS; the lines it prints name a state
    word, never the token. A daemon: it ends with zap-baseline.py. `rounds` bounds the loop (tests)."""

    def __init__(self, zap, login, origin, lifetime, *, grant=None, sleep=time.sleep, generation=1, rounds=None):
        super().__init__(name='secops-dast-token-refresh', daemon=True)
        self.zap, self.login, self.origin = zap, login, origin
        self.delay = zap_refresh_delay(lifetime)
        self.grant, self.sleep, self.generation, self.rounds = grant, sleep, generation, rounds

    def run(self):
        done = 0
        while self.rounds is None or done < self.rounds:
            done += 1
            self.sleep(self.delay)
            try:
                token, lifetime = zap_token_grant(self.login, post=self.grant)
                zap_set_token(self.zap, self.origin, token, self.generation + 1)
            except ZapLoginError as exc:
                print(f'run-scanner: the scan login token was not renewed ({exc.state}); trying again in '
                      f'{ZAP_TOKEN_RETRY_SECONDS} s', flush=True)
                self.delay = ZAP_TOKEN_RETRY_SECONDS
                continue
            zap_drop_token(self.zap, self.generation)
            self.generation += 1
            self.delay = zap_refresh_delay(lifetime)
            print('run-scanner: the scan login token was renewed', flush=True)


def zap_auth_start(zap, login_dir, origin, *, grant=None, sleep=time.sleep, start_thread=True):
    """Called by the scan hook's `zap_started` in ZAP's process: the grant, the replacer rule for `origin`, and the
    renewal thread. Raises `ZapLoginError` (fixed text) when it fails, so zap-baseline.py stops instead of scanning
    without the login. Returns the thread (None without one)."""
    host = urllib.parse.urlsplit(origin).hostname or ''
    try:
        login = zap_login_read(login_dir)
        token, lifetime = zap_token_grant(login, post=grant)
        zap_set_token(zap, origin, token, 1)
    except ZapLoginError as exc:
        print(f'run-scanner: the scan login could not be set in ZAP ({exc.state})', flush=True)
        raise
    print(f'run-scanner: the scan login is set in ZAP for {host}', flush=True)
    if not start_thread:
        return None
    thread = ZapTokenRefresher(zap, login, origin, lifetime, grant=grant, sleep=sleep)
    thread.start()
    return thread


def zap_hook_source(login_dir=None, target=None):
    """The hook file's text: ZAP_HOOK_SOURCE as it is, plus the login part when the scan has a login."""
    if not login_dir:
        return ZAP_HOOK_SOURCE
    return ZAP_HOOK_SOURCE + ZAP_HOOK_AUTH_SOURCE % (os.path.abspath(__file__), login_dir, zap_origin(target))


# -- DAST-20-E: API scans from an OpenAPI document ------------------------------------------------------------------
#
# `zap-api-scan.py -t <document> -f openapi -O <target origin> [-S]`. run-scanner reads the document first (an address on
# the target, fetched here with no redirect followed, or the ConfigMap file of a repository document), checks it with
# the rules of the application's `services/dast_api_spec.check_document` (kept in step by
# tests/test_dast_20e_runner.py), writes it into /zap/wrk and hands ZAP that file. `-S` only skips ZAP's active scan
# (zap-api-scan.py 2.16.1, verified in the image): the import still sends every operation of the document. So without
# `--zap-api-writes` (the definition's confirmation and the host row's permission, frozen by the application) the
# runner removes every operation beyond GET, HEAD and OPTIONS from the document before ZAP imports it, writes that
# stripped copy and points `-t` at it (a passive scan sends reads only), and logs one line with the counts. A document
# with no read operation is exit 79 (nothing to scan: ZAP imports no URL and would fail). With the flag the document
# stays whole. A document behind the scan login is fetched with the scan token, to the target's origin only. A refusal
# is exit 79 with a fixed sentence; ZAP is not started.

ZAP_API_SCRIPT = 'zap-api-scan.py'
ZAP_API_DOCUMENT_REFUSED = 79
ZAP_API_DOCUMENT_MAX_BYTES = 768 * 1024
ZAP_API_DOCUMENT_NAME = 'secops-openapi'
ZAP_API_OPERATION_METHODS = ('get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace')
ZAP_API_READ_METHODS = frozenset({'get', 'head', 'options'})
ZAP_API_MAX_NODES = 400_000
ZAP_API_MAX_ALIASES = 20
#: The sentences, word for word the English msgids of services/dast_api_spec.py (the scan page shows the app's sentence
#: for exit 79 and this one as the runner's last output).
ZAP_API_SENTENCES = {
    'not_openapi': 'The API document is not an OpenAPI 3 or Swagger 2.0 document.',
    'too_large': 'The API document is larger than 768 KiB.',
    'one_document': 'The API file holds more than one YAML document; an OpenAPI file holds one.',
    'external_ref': 'The API document refers to another file ($ref); only references inside the document are read, '
                    'so ZAP never fetches a file from another address.',
    'too_big_tree': 'The API document has too many entries to scan.',
    'servers': "The API document's servers are not the target: every server address in it must use the target's "
               "scheme, host and port, or be a path.",
    'no_operations': 'The API document has no operation to scan.',
    'nothing_to_scan': 'Every operation in the API document changes data, and a scan that does not allow that sends '
                       'only read operations (GET, HEAD, OPTIONS), so there is nothing to scan. Allow operations that '
                       'change data in the definition (with the confirmation, and the host row allowing active '
                       'scans), or use a document with read operations.',
    'unreadable': 'The API document is not UTF-8 JSON or YAML (a YAML alias or a custom tag counts as unreadable).',
    'off_target': 'The API document address is not on the target.',
    'not_fetched': 'The API document address did not answer with the document.',
    'refused': 'The API document address answered with a refusal (401 or 403) or a redirect instead of the document. '
               'A redirect is not followed, and the scan token is sent only when the definition has a login.',
    'missing': 'The API document file is missing from the scan container.',
}


class ZapApiDocumentError(Exception):
    """A document run-scanner refuses; the message is a fixed sentence of ZAP_API_SENTENCES."""


def _zap_api_refuse(code, **params):
    text = ZAP_API_SENTENCES[code]
    return ZapApiDocumentError(text % params if params else text)


def zap_api_fetch(url, max_bytes=ZAP_API_DOCUMENT_MAX_BYTES, token=None):
    """One GET of the document address: TLS verified for https, 5 s to connect, 20 s to read, no redirect followed, at
    most `max_bytes` + 1 bytes read. The body of a 2xx answer, or None (no answer, a 5xx, any other status: a passing
    fault that keeps its retry). A 401, 403 or redirect (3xx) is the address refusing the request: the same request
    fails the same way, so it is the fixed `refused` sentence (exit 79, not retried; DAST-20-E-F2). `token` (the scan
    login's) is sent as `Authorization: Bearer` to this one address; the caller has checked that it is on the
    target's origin."""
    import http.client
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == 'https':
        connection = _https_connection(parts)
    elif parts.scheme == 'http':
        connection = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=ZAP_CONNECT_TIMEOUT_SECONDS)
    else:
        return None
    path = (parts.path or '/') + (f'?{parts.query}' if parts.query else '')
    try:
        connection.connect()
        connection.sock.settimeout(ZAP_READ_TIMEOUT_SECONDS)
        headers = {'User-Agent': 'SecOps-Center-DAST-api-document',
                   'Accept': 'application/json, application/yaml, text/yaml, */*'}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        connection.request('GET', path, headers=headers)
        response = connection.getresponse()
        if response.status in (401, 403) or 300 <= response.status < 400:
            raise _zap_api_refuse('refused')
        body = response.read(max_bytes + 1)
        return body if 200 <= response.status < 300 else None
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        connection.close()


def _zap_api_load(data):
    """`(document, format)` of the bytes: UTF-8, JSON or YAML (SafeLoader with every alias refused), one document."""
    if len(data) > ZAP_API_DOCUMENT_MAX_BYTES:
        raise _zap_api_refuse('too_large')
    try:
        text = data.decode('utf-8-sig')
    except UnicodeDecodeError:
        raise _zap_api_refuse('unreadable') from None
    if '\x00' in text or not text.strip():
        raise _zap_api_refuse('unreadable')
    if text.lstrip()[:1] in ('{', '['):
        try:
            return json.loads(text), 'json'
        except (ValueError, RecursionError):
            raise _zap_api_refuse('unreadable') from None
    try:
        import yaml
    except ImportError:                     # the runner image's Python has no YAML; ZAP's image has it
        raise _zap_api_refuse('unreadable') from None

    class _NoAliasLoader(yaml.SafeLoader):
        def compose_node(self, parent, index):
            if self.check_event(yaml.events.AliasEvent):
                raise yaml.YAMLError('alias')
            return super().compose_node(parent, index)
    try:
        documents = [document for document in yaml.load_all(text, Loader=_NoAliasLoader) if document is not None]
    except (yaml.YAMLError, RecursionError):
        raise _zap_api_refuse('unreadable') from None
    if len(documents) != 1:
        raise _zap_api_refuse('one_document' if documents else 'not_openapi')
    return documents[0], 'yaml'


def _zap_api_server_fits(url, origin):
    text = url or '/'
    if text.startswith('//'):
        text = origin.split('://', 1)[0] + ':' + text
    if '://' not in text:
        return True
    scheme, rest = text.split('://', 1)
    if '{' in scheme or '{' in rest.split('/', 1)[0]:
        return False
    return zap_origin(text) == origin


def _zap_api_server_url(server):
    url = server.get('url') if isinstance(server, dict) else server
    url = str(url or '').strip()
    variables = server.get('variables') if isinstance(server, dict) and isinstance(server.get('variables'), dict) else {}

    def replace(match):
        variable = variables.get(match.group(1))
        default = variable.get('default') if isinstance(variable, dict) else None
        return str(default) if default not in (None, '') else match.group(0)
    return re.sub(r'\{([^{}]*)\}', replace, url)


def zap_api_inspect(data, target):
    """`(document, format, read operations, operations beyond GET/HEAD/OPTIONS)` of an acceptable document for a scan
    of `target`, or `ZapApiDocumentError` with its fixed sentence: the rules of services/dast_api_spec.check_document.
    The methods rule is not here: it is `zap_api_strip_writes`'s, since it depends on the definition."""
    origin = zap_origin(target)
    document, fmt = _zap_api_load(data)
    if not isinstance(document, dict):
        raise _zap_api_refuse('not_openapi')
    swagger, openapi = document.get('swagger'), document.get('openapi')
    if str(swagger) == '2.0' and openapi is None:
        version = '2.0'
    elif openapi is not None and swagger is None and re.match(r'^3\.\d+(\.\d+)?$', str(openapi)):
        version = str(openapi)
    else:
        raise _zap_api_refuse('not_openapi')
    paths = document.get('paths')
    if not isinstance(paths, dict):
        raise _zap_api_refuse('not_openapi')
    stack, seen = [document], 0
    while stack:
        node = stack.pop()
        seen += 1
        if seen > ZAP_API_MAX_NODES:
            raise _zap_api_refuse('too_big_tree')
        if isinstance(node, dict):
            for key, value in node.items():
                if key == '$ref' and not (isinstance(value, str) and value.startswith('#')):
                    raise _zap_api_refuse('external_ref')
                if isinstance(value, (dict, list)):
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(value for value in node if isinstance(value, (dict, list)))
    if version == '2.0':
        host, schemes = document.get('host'), document.get('schemes')
        scheme = origin.split('://', 1)[0] if origin else ''
        if host is not None and (not isinstance(host, str) or not origin
                                 or zap_origin(f'{scheme}://{host.strip()}/') != origin):
            raise _zap_api_refuse('servers')
        if schemes is not None and (not isinstance(schemes, list) or scheme not in [str(s).lower() for s in schemes]):
            raise _zap_api_refuse('servers')
    else:
        holders = [document]
        for item in paths.values():
            if isinstance(item, dict):
                holders.append(item)
                holders.extend(item.get(method) for method in ZAP_API_OPERATION_METHODS)
        for holder in holders:
            servers = holder.get('servers') if isinstance(holder, dict) else None
            if servers is None:
                continue
            if not isinstance(servers, list):
                raise _zap_api_refuse('servers')
            for server in servers:
                if not _zap_api_server_fits(_zap_api_server_url(server), origin):
                    raise _zap_api_refuse('servers')
    reads = writes = 0
    for item in paths.values():
        if not isinstance(item, dict):
            continue
        for method in ZAP_API_OPERATION_METHODS:
            if isinstance(item.get(method), dict):
                if method in ZAP_API_READ_METHODS:
                    reads += 1
                else:
                    writes += 1
    if not reads + writes:
        raise _zap_api_refuse('no_operations')
    return document, fmt, reads, writes


def zap_api_document_check(data, target):
    """`format` of an acceptable document for a scan of `target` (`zap_api_inspect`), or `ZapApiDocumentError`."""
    return zap_api_inspect(data, target)[1]


def zap_api_strip_writes(document):
    """Remove from `document` (in place) every operation whose method is not GET, HEAD or OPTIONS, so ZAP's import can
    request reads only: a path item left with no operation goes too (parameters alone are nothing to scan), and so do
    the places an operation can sit outside `paths` (OpenAPI 3.1 `webhooks`, the operations of `components.pathItems`,
    which a `$ref` path item may point at). Returns `(operations kept, operations removed)`, counted over `paths`."""
    kept = removed = 0
    paths = document['paths']
    for key in list(paths):
        item = paths[key]
        if not isinstance(item, dict):
            continue
        had = left = 0
        for method in ZAP_API_OPERATION_METHODS:
            if isinstance(item.get(method), dict):
                had += 1
            if method in ZAP_API_READ_METHODS:
                left += 1 if isinstance(item.get(method), dict) else 0
            else:
                item.pop(method, None)
        kept += left
        removed += had - left
        if had and not left:
            del paths[key]
    document.pop('webhooks', None)
    components = document.get('components')
    shared = components.get('pathItems') if isinstance(components, dict) else None
    if isinstance(shared, dict):
        for item in shared.values():
            if isinstance(item, dict):
                for method in ZAP_API_OPERATION_METHODS:
                    if method not in ZAP_API_READ_METHODS:
                        item.pop(method, None)
    return kept, removed


def _zap_api_local_file(source):
    """Whether `source` is a regular file the runner may read as the API document. A Kubernetes ConfigMap volume
    presents every key as a symlink (`openapi.yaml -> ..data/openapi.yaml`, `..data -> ..<timestamp>/`), so a symlink
    is accepted when it resolves to a regular file inside the directory that names it (DAST-20-E-F1: refusing every
    symlink refused every repository document in a real pod); one that leads out of that directory is refused."""
    if not source or not os.path.isfile(source):
        return False
    if not os.path.islink(source):
        return True
    directory = os.path.realpath(os.path.dirname(os.path.abspath(source)))
    real = os.path.realpath(source)
    return os.path.isfile(real) and os.path.commonpath([directory, real]) == directory and real != directory


def zap_api_prepare(scanner_argv, work_dir, *, writes_allowed=False, fetch=None, token=None):
    """Read and check the document `-t` names (an address on `-O`'s origin, or a file), write it into `work_dir` and
    return `(argument list with -t naming that file, the document's own bytes, (operations kept, removed))`;
    `ZapApiDocumentError` with the fixed sentence otherwise. Without `writes_allowed` the file ZAP gets is a JSON copy
    with every operation beyond GET, HEAD and OPTIONS removed (`zap_api_strip_writes`); the bytes returned (the
    routing source) are the document as it was. `token` (the scan login's) goes only with the fetch of an address on
    `-O`'s origin, which is checked before any request. The counts line is printed here (no path, no address)."""
    origin = _flag_value(scanner_argv, '-O') or ''
    source = _flag_value(scanner_argv, '-t') or ''
    if source.startswith(('http://', 'https://')):
        if not zap_origin(source) or zap_origin(source) != zap_origin(origin):
            raise _zap_api_refuse('off_target')
        data = (fetch or zap_api_fetch)(source, token=token)
        if data is None:
            raise _zap_api_refuse('not_fetched')
    else:
        if not _zap_api_local_file(source):
            raise _zap_api_refuse('missing')
        with open(source, 'rb') as handle:
            data = handle.read(ZAP_API_DOCUMENT_MAX_BYTES + 1)
    document, fmt, reads, writes = zap_api_inspect(data, origin)
    counts = (reads + writes, 0) if writes_allowed else (reads, writes)
    if writes_allowed or not writes:
        body = data
    else:
        kept, removed = zap_api_strip_writes(document)
        try:
            body = json.dumps(document, ensure_ascii=False, default=str).encode('utf-8')
        except (TypeError, ValueError, RecursionError):
            raise _zap_api_refuse('unreadable') from None
        fmt, counts = 'json', (kept, removed)
    print(f'run-scanner: API document operations kept {counts[0]}, removed {counts[1]}'
          + ('' if writes_allowed else ' (reads only: GET, HEAD, OPTIONS)'), file=sys.stderr, flush=True)
    if not counts[0]:
        raise _zap_api_refuse('nothing_to_scan')
    path = os.path.join(work_dir, f'{ZAP_API_DOCUMENT_NAME}.{fmt}')
    with open(path, 'wb') as handle:
        handle.write(body)
    argv = list(scanner_argv)
    argv[argv.index('-t') + 1] = path
    return argv, data, counts


def _copy_if_present(source, destination):
    if destination and os.path.isfile(source) and not os.path.islink(source):
        shutil.copyfile(source, destination)
        return True
    return False


def run_zap(scanner_argv, report_path, html_path=None, visits_path=None, *, work_dir=ZAP_WORK_DIR,
            zap_home=ZAP_HOME_DIR, process=None, reachable=None, environ=None, limit_files=ZAP_CGROUP_LIMIT_FILES,
            login_dir=None, auth_check=None, grant=None, auth_probe=None, api_spec_path=None, api_writes=False,
            api_fetch=None):
    """Run one ZAP scan. Returns `(exit code, stderr tail, facts)`; facts are `{'visited_urls_written', 'target_host'}`,
    and `dast_auth` (a ZAP_AUTH_* word) when the scan has a login (DAST-20-D: `login_dir`, `auth_check`).

    78 when the target did not answer (ZAP is not started, nothing is written), or when the scan login was refused or
    the check address did not accept it; ZAP's own code otherwise, except that a run that exited 0, 1 or 2 without a
    report is recorded as 3: a scan that wrote nothing is not a clean scan."""
    process = process or run_scanner_process
    reachable = reachable or zap_reachable
    # DAST-20-E: an API scan's target is its `-O` origin; `-t` names the document.
    api = bool(scanner_argv) and scanner_argv[0] == ZAP_API_SCRIPT
    target = (_flag_value(scanner_argv, '-O') if api else zap_target(scanner_argv)) or ''
    host = urllib.parse.urlsplit(target).hostname or ''
    facts = {'visited_urls_written': False, 'target_host': host}
    script = _zap_script(scanner_argv[0] if scanner_argv else '', zap_home)
    if script is None or not target:
        return ZAP_FAILED, b'run-scanner: the ZAP argument list names no known script or no target', facts
    if api:
        mode = 'passive' if '-S' in scanner_argv else 'active'
    else:
        mode = 'active' if scanner_argv[0] == 'zap-full-scan.py' else 'passive'
    # The host only: the path of a target can carry what its owner would not log (plan 7, Logs).
    print(f'run-scanner: ZAP {"API " if api else ""}{mode} scan of {host}', file=sys.stderr, flush=True)
    zap_stage('reachability')
    if not reachable(target):
        print(f'run-scanner: {host} did not answer from the scan runner; ZAP was not started', file=sys.stderr,
              flush=True)
        return ZAP_NOT_STARTED, f'the target {host} did not answer from the scan runner'.encode(), facts
    token = None
    if login_dir:
        zap_stage('login')
        state, refusal, token = zap_login_grant(login_dir, target, auth_check, grant=grant, probe=auth_probe)
        facts['dast_auth'] = state
        if refusal is not None:
            print(f'run-scanner: {refusal} ({host})', file=sys.stderr, flush=True)
            return ZAP_NOT_STARTED, refusal.encode(), facts
        print(f'run-scanner: the scan login works for {host} ({state})', file=sys.stderr, flush=True)
    os.makedirs(work_dir, exist_ok=True)
    for name in ('zap-report.xml', 'zap-report.html', ZAP_VISITS_NAME, f'{ZAP_API_DOCUMENT_NAME}.json',
                 f'{ZAP_API_DOCUMENT_NAME}.yaml'):
        stale = os.path.join(work_dir, name)
        if os.path.lexists(stale):
            os.remove(stale)
    if api:
        # DAST-20-E: the document, read and checked before ZAP starts (exit 79 and a fixed sentence when refused).
        zap_stage('document')
        try:
            # DAST-20-E-F: the scan token goes to an address document of a scan with a login (the target's origin only,
            # `zap_api_prepare` refuses any other before a request); a repository document is a file and needs none.
            scanner_argv, document, _counts = zap_api_prepare(scanner_argv, work_dir, writes_allowed=api_writes,
                                                              fetch=api_fetch, token=token)
        except ZapApiDocumentError as exc:
            print(f'run-scanner: {exc} ({host})', file=sys.stderr, flush=True)
            return ZAP_API_DOCUMENT_REFUSED, str(exc).encode(), facts
        finally:
            token = None
        if api_spec_path:
            with open(api_spec_path, 'wb') as handle:
                handle.write(document)
        print(f'run-scanner: the API document of {host} was read ({len(document)} bytes)', file=sys.stderr,
              flush=True)
    with open(os.path.join(work_dir, ZAP_HOOK_NAME), 'w', encoding='utf-8') as handle:
        handle.write(zap_hook_source(login_dir, target))
    zap_write_jvm_properties(os.environ if environ is None else environ, limit_files)
    rc, tail = process([script, *scanner_argv[1:]])
    report = os.path.join(work_dir, _flag_value(scanner_argv, '-x') or 'zap-report.xml')
    html = os.path.join(work_dir, _flag_value(scanner_argv, '-r') or 'zap-report.html')
    copied = _copy_if_present(report, report_path)
    _copy_if_present(html, html_path)
    facts['visited_urls_written'] = _copy_if_present(os.path.join(work_dir, ZAP_VISITS_NAME), visits_path)
    if rc in ZAP_COMPLETED_EXIT_CODES and not copied:
        rc, tail = ZAP_FAILED, b'ZAP exited without writing its report'
    return rc, tail, facts


def _run_zap_task(args, scanner_argv, started):
    """run-scanner's ZAP branch: `run_zap`, then the exit file and the metadata the uploader reads, as for every
    scanner (the container exits 0 whatever ZAP did, so the uploader runs and delivers the outcome)."""
    rc, tail, facts = run_zap(scanner_argv, args.report, args.zap_html, args.zap_visited,
                              login_dir=args.zap_login_dir, auth_check=args.zap_auth_check,
                              api_spec_path=args.zap_api_spec, api_writes=args.zap_api_writes)
    with open(args.exit_file, 'w', encoding='utf-8') as handle:
        handle.write(str(rc))
    metadata = {'scanner': args.scanner, 'report_kind': args.report_kind, 'attempt': int(args.attempt),
                'exit_code': rc, 'duration_seconds': round(time.time() - started, 3),
                'scanner_version': (zap_report_version(args.report) or zap_version(os.environ))
                if rc not in (ZAP_NOT_STARTED, ZAP_API_DOCUMENT_REFUSED) else 'unknown',
                'visited_urls_written': facts['visited_urls_written']}
    if facts.get('dast_auth'):
        # DAST-20-D: a fixed word (ZAP_AUTH_*), the scan page's "authenticated" line.
        metadata['dast_auth'] = facts['dast_auth']
    if rc != 0:
        metadata['error_tail'] = error_tail(tail)
    with open(args.meta_file, 'w', encoding='utf-8') as handle:
        json.dump(metadata, handle, sort_keys=True)
    return 0


def run_scanner(argv):
    if '--' not in argv:
        raise SystemExit('run-scanner requires -- before scanner arguments')
    separator = argv.index('--')
    before, scanner_argv = argv[:separator], argv[separator + 1:]
    parser = argparse.ArgumentParser()
    parser.add_argument('--scanner', required=True)
    parser.add_argument('--report-kind', required=True)
    parser.add_argument('--report', required=True)
    parser.add_argument('--exit-file', required=True)
    parser.add_argument('--meta-file', required=True)
    parser.add_argument('--attempt', required=True)
    # Written by the manifest builder only into Jobs that have the build sandbox: this Job must have a resolve.json.
    parser.add_argument('--require-build-resolution', action='store_true')
    # MS-07N (07N-2 contract): Trivy only, the build volume's deps directory; Trivy also scans the lock files there, in a
    # second pass (`trivy fs` takes one target), and reads the sandbox's result from <dir>/resolve.json.
    parser.add_argument('--build-deps')
    # SCANCFG-01 phase 3 (Gitleaks only): the directory names and file name globs the generated configuration leaves out.
    # Written as `--flag=value` by the application, so a name that starts with `-` is a value, not an option.
    parser.add_argument('--gitleaks-exclude-dir', action='append', default=[])
    parser.add_argument('--gitleaks-exclude-file', action='append', default=[])
    # SCANCFG-01 phase 2 (Gitleaks only): a scan definition that does not extend the repository's .gitleaks.toml.
    parser.add_argument('--gitleaks-no-repo-config', action='store_true')
    # DAST-20-B (ZAP only): where the HTML report and the visited-URL list go (`=` form, written by the application).
    parser.add_argument('--zap-html')
    parser.add_argument('--zap-visited')
    # DAST-20-D (ZAP only): the directory of the attempt's login Secret and the check address (`=` form).
    parser.add_argument('--zap-login-dir')
    parser.add_argument('--zap-auth-check')
    # DAST-20-E (ZAP API scans only): where the scanned OpenAPI document goes (`=` form), and whether its operations
    # beyond GET may be sent (the definition's confirmation and the host row's permission, frozen by the application).
    parser.add_argument('--zap-api-spec')
    parser.add_argument('--zap-api-writes', action='store_true')
    args = parser.parse_args(before)
    binaries = {
        'Trivy': 'trivy', 'Trivy Image': 'trivy', 'Semgrep': 'semgrep',
        'OSV-Scanner': 'osv-scanner', 'Syft': 'syft', 'Dependency-Check':
        '/opt/tools/dependency-check/bin/dependency-check.sh',
        'Gitleaks': 'gitleaks', 'Grype': 'grype',
        # The script is the first argument the application wrote (zap-baseline.py or zap-full-scan.py, run_zap checks).
        'ZAP': 'zap',
    }
    binary = binaries.get(args.scanner)
    if not binary:
        raise SystemExit(f'unsupported scanner: {args.scanner}')
    started = time.time()
    os.makedirs(os.path.dirname(args.report), exist_ok=True)
    if args.scanner == 'ZAP':
        return _run_zap_task(args, scanner_argv, started)
    refusal = None
    build = None
    if args.scanner == 'Dependency-Check' and '--noupdate' in scanner_argv:
        # An offline scan reads the database the depcheck-update job built on the volume (INT-09 part 9, P9-3 (ii)).
        refusal = depcheck_prepare(scanner_argv, os.environ)
    if args.scanner == 'OSV-Scanner':
        # An offline scan with no dump on the volume must not read as a clean scan (fail closed, like Dependency-Check).
        refusal = osv_offline_prepare(scanner_argv, os.environ)
    if args.scanner == 'Gitleaks':
        # SCANCFG-01 phase 3: the generated configuration the argument list names; a failure is exit 78, not a scan.
        refusal = gitleaks_prepare(scanner_argv, args.gitleaks_exclude_dir, args.gitleaks_exclude_file,
                                   honor_repo_config=not args.gitleaks_no_repo_config)
    if args.scanner == 'Dependency-Check' and refusal is None:
        # Manual Scan 07-3: a Job with the build sandbox leaves /build/resolve.json; a Job without it has no such file.
        # The database check comes first, so a scan that is refused here still records the db_version it would have used.
        build = build_resolution()
        if build is None and args.require_build_resolution:
            # The Job has the sandbox, so the file must be there: its absence is a sandbox that did not run or an image
            # that does not write it, and a scan of dependencies nobody resolved must not read as a clean one (MS07).
            build = {'resolved': 0, 'failed': 0, 'summary': None,
                     'refusal': f'the build sandbox left no {os.path.basename(BUILD_RESOLVE_PATH)}: the dependencies were '
                                'not resolved, so Dependency-Check was not started'}
        # A valid file goes to the uploader whatever the scan does next (a scan that does not start is the one whose
        # page most needs the modules); an invalid one is not copied.
        copy_build_resolution(build, os.path.dirname(args.report))
    trivy_deps = False
    if args.scanner == 'Trivy' and refusal is None:
        # MS-07N, 07N-3: a Job whose sandbox restored .NET projects leaves /build/deps/resolve.json (the one file of the
        # build volume the Trivy container sees). The application asks for the gate (--require-build-resolution) only when
        # the scope has no manifest Trivy reads without the sandbox: then no resolved project means exit 79 and no
        # scan, as for Dependency-Check. Without the flag Trivy runs whatever the sandbox did, and the page reads the
        # result as incomplete. A Job without the sandbox has no such file and no --build-deps: nothing changes.
        resolve = (os.path.join(args.build_deps, 'resolve.json') if args.build_deps else BUILD_RESOLVE_TRIVY_PATH)
        build = build_resolution(resolve, scanner='Trivy')
        if build is None and args.require_build_resolution:
            build = {'resolved': 0, 'failed': 0, 'summary': None,
                     'refusal': f'the build sandbox left no {os.path.basename(resolve)}: the .NET '
                                'projects were not restored, so Trivy was not started'}
        copy_build_resolution(build, os.path.dirname(args.report), scanner='Trivy')
        if build is not None and build['refusal'] and not args.require_build_resolution:
            build = {**build, 'refusal': None}
        trivy_deps = bool(args.build_deps)
    if refusal is not None:
        rc = {'OSV-Scanner': OSV_NOT_STARTED, 'Gitleaks': GITLEAKS_NOT_STARTED}.get(args.scanner, DEPCHECK_NOT_STARTED)
        stderr_tail = f'{refusal[1]}'.encode()
        print(f'run-scanner: {args.scanner} was not started: {refusal[1]}', file=sys.stderr, flush=True)
    elif build is not None and build['refusal']:
        rc, stderr_tail = BUILD_UNRESOLVED, build['refusal'].encode()
        print(f'run-scanner: {build["refusal"]}', file=sys.stderr, flush=True)
    elif trivy_deps:
        rc, stderr_tail = run_trivy_with_build_deps(binary, scanner_argv, args.report, args.build_deps)
    elif args.scanner == 'Trivy':
        # MS-TRIVY-01: a scope with several paths is one `trivy fs` pass per path (it takes one target).
        rc, stderr_tail = run_trivy_sources(binary, scanner_argv, args.report)
    else:
        rc, stderr_tail = run_scanner_process([binary, *scanner_argv])
    with open(args.exit_file, 'w', encoding='utf-8') as handle:
        handle.write(str(rc))
    version_env = {
        'Trivy': 'TRIVY_VERSION', 'Trivy Image': 'TRIVY_VERSION',
        'Semgrep': 'SEMGREP_VERSION', 'OSV-Scanner': 'OSV_SCANNER_VERSION',
        'Syft': 'SYFT_VERSION', 'Dependency-Check': 'DEPENDENCY_CHECK_VERSION',
        'Gitleaks': 'GITLEAKS_VERSION', 'Grype': 'GRYPE_VERSION',
    }
    metadata = {'scanner': args.scanner, 'report_kind': args.report_kind,
                'attempt': int(args.attempt), 'exit_code': rc,
                'duration_seconds': round(time.time() - started, 3),
                'scanner_version': os.environ.get(version_env[args.scanner], 'unknown')}
    try:
        db_version = refusal[0] if refusal is not None else scanner_db_version(args.scanner, scanner_argv, os.environ)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:     # the scan's own exit code says what happened
        db_version = f'unreadable: {exc.__class__.__name__}'
    if db_version:
        metadata['db_version'] = db_version
    if rc != 0:
        metadata['error_tail'] = error_tail(stderr_tail)
    unresolved = getattr(stderr_tail, 'maven_version_warnings', 0)
    if unresolved and args.scanner in ('Trivy', 'Trivy Image'):
        # The report is valid but lacks the Maven dependencies whose versions Trivy could not determine (INT-09-MVN-C).
        metadata['maven_versions_unresolved'] = unresolved
    if unresolved and args.scanner == 'Trivy':
        # INT-09-MVN-SEEDS: the parents and BOMs this project declares that the local Maven repository lacks. Only a
        # filesystem scan reads pom.xml files, only an incomplete one has something to add, and only a Job that has a
        # repository (feed mode) has anything to compare with. A hint: whatever goes wrong here, the scan's result stands.
        try:
            repository = maven_repository_root(os.environ)
            if os.path.isdir(repository):
                missing, total = maven_missing_parents(maven_scan_targets(scanner_argv), repository,
                                                       _load_scanner_data_update())
                if missing:
                    metadata['maven_missing_parents'] = missing
                    metadata['maven_missing_parents_total'] = total
        except Exception as exc:    # noqa: BLE001 - not the scan's failure
            print(f'run-scanner: maven seeds: not collected ({exc.__class__.__name__})', file=sys.stderr, flush=True)
    if build is not None and build['summary'] is not None:
        metadata['build_resolution_summary'] = build['summary']
    if args.scanner == 'Semgrep':
        try:
            metadata['ruleset_version'] = semgrep_ruleset_version(scanner_argv, os.environ)
        except OSError as exc:   # unreadable rules: the scan's own exit code already says what happened
            metadata['ruleset_version'] = f'unreadable: {exc.__class__.__name__}'
    with open(args.meta_file, 'w', encoding='utf-8') as handle:
        json.dump(metadata, handle, sort_keys=True)
    # The scanner's outcome is on disk for the uploader: this container exits 0 whatever the scanner did, so the
    # pod goes on to the next scanner and to the uploader, which delivers the exit code and the reason. Until
    # 2026-10-01 it exited with the scanner's own code: a failed scanner (or OSV-Scanner's exit 1 on findings) ended
    # the pod before the uploader ran, and the scan page showed only "Job has reached the specified backoff limit".
    # A bad invocation of run-scanner itself (argparse, an unsupported scanner) still fails above.
    return 0


def upload_report(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument('--callback-base', required=True)
    parser.add_argument('--token-file', required=True)
    parser.add_argument('--job', required=True, type=int)
    parser.add_argument('--attempt', required=True, type=int)
    parser.add_argument('--retries', default='5', type=int)
    parser.add_argument('--retry-delay', default='10', type=int)
    parser.add_argument('--report', action='append', default=[])
    args = parser.parse_args(argv)
    # RUNNER-01 part 2.2: the in-process executor passes the job token in CALLBACK_TOKEN_ENV; --token-file otherwise.
    token = (os.environ.get(CALLBACK_TOKEN_ENV) or '').strip() \
        or open(args.token_file, encoding='utf-8').read().strip()
    endpoint = args.callback_base.rstrip('/') + f'/api/manual-scans/{args.job}/tasks/'
    for spec in args.report:
        task_id, attempt, kind, path, exit_path, meta_path = spec.split(':', 5)
        payload = open(path, 'rb').read() if os.path.exists(path) else b''
        metadata = json.load(open(meta_path, encoding='utf-8')) if os.path.exists(meta_path) else {}
        exit_code = open(exit_path, encoding='utf-8').read().strip() if os.path.exists(exit_path) else ''
        form = {'attempt': attempt, 'report_kind': kind, 'filename': os.path.basename(path),
                'exit_code': exit_code, 'scanner_version': metadata.get('scanner_version', ''),
                'ruleset_version': metadata.get('ruleset_version', ''),
                'db_version': metadata.get('db_version', ''),
                # A failed scanner's last stderr lines (run-scanner's error_tail): why, when there is no report.
                'scanner_error': metadata.get('error_tail', ''),
                'checksum_sha256': hashlib.sha256(payload).hexdigest()}
        if metadata.get('dast_auth') in ZAP_AUTH_STATES:
            # DAST-20-D: what the scan login did, a fixed word.
            form['dast_auth'] = metadata['dast_auth']
        if metadata.get('maven_versions_unresolved'):
            # How many times Trivy said it could not determine a Maven dependency's version; the count, not the log.
            form['maven_versions_unresolved'] = int(metadata['maven_versions_unresolved'])
        missing = metadata.get('maven_missing_parents')
        if isinstance(missing, list):
            # INT-09-MVN-SEEDS: the coordinates (JSON text of a list, at most 20 labels of at most 503 characters) and
            # how many there were in all (a number); the dashboard checks both again.
            labels = [label for label in missing
                      if isinstance(label, str) and len(label) <= MAVEN_LABEL_MAX_CHARS][:MAVEN_MISSING_PARENTS_MAX]
            if labels:
                total = metadata.get('maven_missing_parents_total')
                form['maven_missing_parents'] = json.dumps(labels)
                form['maven_missing_parents_total'] = max(total, len(labels)) if isinstance(total, int) else len(labels)
        boundary = ('----secops-' + uuid.uuid4().hex).encode()
        parts = []
        for key, value in form.items():
            parts += [b'--' + boundary,
                      f'Content-Disposition: form-data; name="{key}"'.encode(), b'', str(value).encode()]
        parts += [b'--' + boundary,
                  f'Content-Disposition: form-data; name="file"; filename="{os.path.basename(path)}"'.encode(),
                  b'Content-Type: application/octet-stream', b'', payload, b'--' + boundary + b'--', b'']
        body = b'\r\n'.join(parts)
        url = endpoint + str(task_id) + '/reports'
        for attempt_no in range(args.retries + 1):
            request = urllib.request.Request(url, data=body, method='POST', headers={
                'Authorization': f'Bearer {token}',
                'Content-Type': f'multipart/form-data; boundary={boundary.decode()}'})
            try:
                with urllib.request.urlopen(request, timeout=60) as response:
                    if response.status < 300:
                        break
            except Exception:
                if attempt_no >= args.retries:
                    return 1
                time.sleep(args.retry_delay)
    return 0


# -- depcheck-update (INT-09 part 9, P9-3) ----------------------------------------------------------------------
#
# `depcheck-update` builds Dependency-Check's database once, on the scanner database volume, from the files the intel
# feed put in `<volume>/depcheck/feed/` (`export_scanner_db.py --depcheck`, vendored under scan-runner/vendor/scripts/intel_feed/; docs/intel-feed-format.md
# section 15). Scans then only read `<volume>/depcheck/data` with `--noupdate`. It is the one place in the image that
# runs Dependency-Check with `--updateonly`, and it contacts no network: every source is a `file:` address, no proxy is
# passed, the child gets a scrubbed environment, and a DC log line that names an http(s) address fails the run.
#
# Plan: internal plan INT-09, P9-3. Standard library only, like the rest of this file.
#
# Verified with the real Dependency-Check 12.2.2 (Java 21, a small hand-made feed, a network namespace with no route
# out, 2026-10-10): the argument list below loads NVD, KEV, RetireJS and the suppressions from `file:` addresses, the
# log has no http(s) address, and a `--noupdate` scan of a log4j-core 2.14.1 jar finds CVE-2021-44228 with its KEV
# entry. Not verified: the image's Java 17, a real 2002-2026 NVD feed (load time, memory, the size of the database), and
# the cluster. See scan-runner/README.md, "depcheck-update".

#: The Dependency-Check this updater is written for. Dockerfile `ARG DEPENDENCY_CHECK_VERSION` says the same, and
#: tests/test_int_09_p9_depcheck_updater.py fails when they differ: a bump changes both, together with this code's review.
DEPCHECK_PINNED_VERSION = '12.2.2'
DEPCHECK_HOME = '/opt/tools/dependency-check'
DEPCHECK_VOLUME = '/db'
#: NVD's own file names (`nvdcve-2.0-<year>.json.gz`); `cache.properties` says so with `prefix=`.
DEPCHECK_FEED_PREFIX = 'nvdcve-2.0-'
DEPCHECK_FIRST_YEAR = 2002
DEPCHECK_KEV_FILE = 'known_exploited_vulnerabilities.json'
DEPCHECK_RETIREJS_FILE = 'jsrepository.json'
DEPCHECK_SUPPRESSIONS_FILE = 'publishedSuppressions.xml'
DEPCHECK_MANIFEST_FILE = 'feed-manifest.json'
#: The same bounds the export tool holds the files to (`export_scanner_db.py`, vendored under scan-runner/vendor/scripts/intel_feed/), repeated because the
#: volume is what is read here, whoever wrote it.
DEPCHECK_MAX_UNPACKED = 8 * 1024 ** 3
DEPCHECK_MAX_JSON = 64 * 1024 ** 2
DEPCHECK_MAX_XML = 32 * 1024 ** 2
DEPCHECK_MAX_META = 4096
#: A whole run (the first load of the NVD files takes minutes; plan section 4, risks). The CronJob's own deadline is shorter or longer
#: by the installation's choice; this one only keeps a hung JVM from holding the lock for ever.
DEPCHECK_TIMEOUT_SECONDS = 6 * 3600
DEPCHECK_DEFAULT_JAVA_OPTS = '-XX:MaxRAMPercentage=70.0'
#: What `--java-opts` / DEPCHECK_UPDATE_JAVA_OPTS may contain: memory sizing, nothing that could point Java at a proxy.
_JAVA_OPT_ALLOWED = re.compile(r'^-(?:Xmx|Xms|Xss)\d+[kKmMgG]?$|^-XX:(?:MaxRAMPercentage|InitialRAMPercentage)=\d{1,3}(?:\.\d)?$')
#: ASCII digits and the whole string (`fullmatch`): `\d` matches Arabic-Indic digits and `$` matches before a trailing
#: newline (review of P9-1/P9-2, F4).
_ISO_UTC = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')
_SHA256 = re.compile(r'[0-9a-f]{64}')
#: Printable ASCII and the line ends: the only characters cache.properties and a .meta file may hold. Java's
#: `Properties.load` ends a line at \n, \r and \r\n only, Python's `splitlines()` at more (\x0b, \x0c, \x1c-\x1e...), so a
#: file with any of them is read differently by the two (F3).
_PRINTABLE_ASCII = re.compile(r'[\x20-\x7e\r\n]*')
_CACHE_KEY = re.compile(r'prefix|lastModifiedDate(?:\.modified|\.[0-9]{4})?')
#: The dates of NVD data must lie between NVD's first year and tomorrow (a 2099 date would make Dependency-Check keep a
#: year as current for ever: F7).
DEPCHECK_EARLIEST = datetime(2002, 1, 1, tzinfo=timezone.utc)
DEPCHECK_DATE_AHEAD = timedelta(days=1)
#: A property file line DC reads as a time: `uuuu-MM-dd'T'HH:mm:ssX`; ours are whole seconds in UTC.
_NETWORK_IN_LOG = re.compile(r'(?i)\bhttps?://')
#: The two help links Dependency-Check prints in the banner of a scan (seen in 12.2.2's output). They are text, not a
#: request, and nothing else is let through.
_BANNER_LINK = re.compile(r'^\s*(?:About ODC|False Positives):\s+https://dependency-check\.github\.io/DependencyCheck/\S*\s*$')

DEPCHECK_EXIT_OK = 0
DEPCHECK_EXIT_FAILED = 1     # the run, its log or the result was wrong; the volume's `data` is as it was
DEPCHECK_EXIT_REFUSED = 2    # a precondition did not hold; nothing was started


class DepcheckRefused(Exception):
    """A precondition does not hold (version, feed checksums, volume); Dependency-Check was not started."""


class DepcheckFailed(Exception):
    """Dependency-Check ran, or its result was checked, and something was wrong; `data` is untouched."""


def _log(message):
    print(f'depcheck-update: {message}', file=sys.stderr, flush=True)


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _read_small(path, limit):
    """The bytes of a file of at most `limit` bytes; DepcheckRefused for a larger or unreadable one."""
    try:
        if os.path.getsize(path) > limit:
            raise DepcheckRefused(f'{os.path.basename(path)} is larger than {limit} bytes')
        with open(path, 'rb') as handle:
            return handle.read(limit + 1)
    except OSError as exc:
        raise DepcheckRefused(f'{os.path.basename(path)} cannot be read: {exc.strerror or exc}') from exc


def depcheck_installed_version(home):
    """The version of the Dependency-Check in `home`, from its core jar's name (`lib/dependency-check-core-<v>.jar`)."""
    jars = glob.glob(os.path.join(home, 'lib', 'dependency-check-core-*.jar'))
    names = [os.path.basename(jar) for jar in jars]
    versions = [m.group(1) for m in (re.fullmatch(r'dependency-check-core-([0-9]+(?:\.[0-9]+)*)\.jar', n) for n in names) if m]
    if len(versions) != 1 or len(names) != 1:
        raise DepcheckRefused(f'cannot tell which Dependency-Check is in {home} ({len(names)} core jars found)')
    if not os.path.isfile(os.path.join(home, 'bin', 'dependency-check.sh')):
        raise DepcheckRefused(f'{home}/bin/dependency-check.sh is missing')
    return versions[0]


def depcheck_check_version(home, environ):
    """The installed version, when it is the one this updater is written for and the image says the same."""
    installed = depcheck_installed_version(home)
    if installed != DEPCHECK_PINNED_VERSION:
        raise DepcheckRefused(f'the image has Dependency-Check {installed}, this updater is written for '
                              f'{DEPCHECK_PINNED_VERSION}; the database format follows the version, so nothing was built')
    declared = environ.get('DEPENDENCY_CHECK_VERSION')
    if declared and declared != installed:
        raise DepcheckRefused(f'DEPENDENCY_CHECK_VERSION says {declared} but {installed} is installed')
    return installed


def depcheck_check_volume(volume):
    """`(depcheck directory, feed directory)` of a volume that is there and can be written, else DepcheckRefused.

    Nothing is created here: a volume without `depcheck/feed` is a wrong mount or a feed that was never exported, and
    making the directory would hide that. The write test is a real file, because a read-only mount can still say
    `os.access(W_OK)`.
    """
    volume = os.path.abspath(volume)
    base = os.path.join(volume, 'depcheck')
    feed = os.path.join(base, 'feed')
    if os.path.islink(base):
        # K8S-1: `scanner-data-update` points `depcheck` at a generation scans may be reading, and builds the next one
        # in its own stage (where `depcheck` is a directory). A build here would change the live generation in place.
        raise DepcheckRefused(f'{base} is a generation link that scanner-data-update manages: run that command, '
                              'not depcheck-update, on this volume')
    if not os.path.isdir(feed):
        raise DepcheckRefused(f'{feed} does not exist: export the intel feed with export_scanner_db.py --depcheck first')
    try:
        handle, probe = tempfile.mkstemp(prefix='.write-test-', dir=base)
        os.close(handle)
        os.remove(probe)
    except OSError as exc:
        raise DepcheckRefused(f'{base} is not writable: {exc.strerror or exc}') from exc
    if re.search(r'\s', volume) or 'modified' in volume.lower():
        # DC splits JAVA_OPTS on spaces, and treats any address containing the word `modified` as NVD's modified file.
        raise DepcheckRefused(f'the volume path {volume} must contain no whitespace and not the word "modified"')
    return base, feed


def _now():
    return datetime.now(timezone.utc)


def _java_lines(text):
    """The lines of `text` as `java.util.Properties.load` ends them: at \\n, \\r and \\r\\n only."""
    return re.split(r'\r\n|\r|\n', text)


def _ascii_text(path, limit):
    """A small file as printable ASCII text with line ends and nothing else, else DepcheckRefused."""
    data = _read_small(path, limit)
    try:
        text = data.decode('ascii')
    except UnicodeDecodeError as exc:
        raise DepcheckRefused(f'{os.path.basename(path)} has a character that is not ASCII') from exc
    if not _PRINTABLE_ASCII.fullmatch(text):
        raise DepcheckRefused(f'{os.path.basename(path)} has a control character: Java and Python would split its '
                              'lines differently')
    return text


def _utc(value, what):
    """A whole-second UTC time (`2026-10-09T22:00:06Z`) as an aware datetime, within NVD's years."""
    if not _ISO_UTC.fullmatch(value or ''):
        raise DepcheckRefused(f'cache.properties has no whole-second UTC time for {what}')
    try:
        moment = datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise DepcheckRefused(f'cache.properties has no whole-second UTC time for {what}') from exc
    if not DEPCHECK_EARLIEST <= moment <= _now() + DEPCHECK_DATE_AHEAD:
        raise DepcheckRefused(f'cache.properties dates {what} {value}, before 2002 or in the future')
    return moment


def _read_properties(path):
    """cache.properties as a dict. Narrower than Java reads it, so that Java and this agree on every key: printable ASCII,
    each line blank, a `#` comment from column 0, or `key=value` with one of our keys, no key twice."""
    values = {}
    for number, line in enumerate(_java_lines(_ascii_text(path, 64 * 1024)), 1):
        if not line or line.startswith('#'):
            continue
        key, separator, value = line.partition('=')
        if not separator or not _CACHE_KEY.fullmatch(key):
            raise DepcheckRefused(f'cache.properties line {number} is not one of Dependency-Check\'s cache keys')
        if key in values:
            raise DepcheckRefused(f'cache.properties gives {key} twice')
        values[key] = value
    return values


def _read_meta(path):
    """NVD's `.meta` file (CRLF `key:value` lines) as a dict, with `size` and `gzSize` as numbers and `moment` the
    file's `lastModifiedDate` as an aware datetime."""
    values = {}
    for line in _java_lines(_ascii_text(path, DEPCHECK_MAX_META)):
        key, _, value = line.partition(':')
        values[key.strip()] = value.strip()
    name = os.path.basename(path)
    try:
        for key in ('size', 'gzSize'):
            if not re.fullmatch(r'[0-9]{1,12}', values.get(key, '')):
                raise ValueError(key)
            values[key] = int(values[key])
        moment = datetime.fromisoformat(values['lastModifiedDate'])
    except (KeyError, ValueError) as exc:
        raise DepcheckRefused(f'{name} has no usable size, gzSize and lastModifiedDate') from exc
    values['moment'] = (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    if not _SHA256.fullmatch(values.get('sha256', '').lower()):
        raise DepcheckRefused(f'{name} has no usable sha256')
    values['sha256'] = values['sha256'].lower()
    return values


def _unpacked_stats(path):
    """(SHA-256, size) of what a gzip file unpacks to; DepcheckRefused for a damaged or too large one."""
    digest, size = hashlib.sha256(), 0
    try:
        with gzip.open(path, 'rb') as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b''):
                digest.update(chunk)
                size += len(chunk)
                if size > DEPCHECK_MAX_UNPACKED:
                    raise DepcheckRefused(f'{os.path.basename(path)} unpacks to more than {DEPCHECK_MAX_UNPACKED} bytes')
    except (OSError, EOFError, zlib.error) as exc:
        raise DepcheckRefused(f'{os.path.basename(path)} is not a complete gzip file: {exc}') from exc
    return digest.hexdigest(), size


def depcheck_read_cache(feed):
    """cache.properties of the feed as `(as_of, years, dates)`: the `modified` file's time, the sorted year list, and
    {year or 'modified': datetime}.

    Held to what Dependency-Check reads (docs/intel-feed-format.md, section 15) and to what the file must say: our prefix;
    whole-second UTC times between 2002 and tomorrow; `lastModifiedDate` equal to `lastModifiedDate.modified`; no key of
    ours twice and no other key; and every year from 2002 to the newest, which is the data's own year or the year before.
    A gap, or a missing newest year, would make Dependency-Check never learn that year's CVEs.
    """
    values = _read_properties(os.path.join(feed, 'cache.properties'))
    if values.get('prefix') != DEPCHECK_FEED_PREFIX:
        raise DepcheckRefused(f'cache.properties says prefix={values.get("prefix")!r}, expected {DEPCHECK_FEED_PREFIX!r}')
    years = sorted(int(m.group(1)) for m in (re.fullmatch(r'lastModifiedDate\.([0-9]{4})', key) for key in values) if m)
    dates = {}
    for key in ['lastModifiedDate', 'lastModifiedDate.modified'] + [f'lastModifiedDate.{year}' for year in years]:
        dates[key.rpartition('.')[2] if '.' in key else 'as_of'] = _utc(values.get(key), key)
    if not years or years != list(range(DEPCHECK_FIRST_YEAR, years[-1] + 1)):
        raise DepcheckRefused(f'cache.properties must list every year from {DEPCHECK_FIRST_YEAR}; it lists {years[:3]}...')
    if dates['as_of'] != dates['modified']:
        raise DepcheckRefused('cache.properties gives lastModifiedDate and lastModifiedDate.modified different times')
    if years[-1] > _now().year:
        raise DepcheckRefused(f'cache.properties lists the year {years[-1]}, which has not begun')
    if years[-1] < dates['modified'].year - 1:
        raise DepcheckRefused(f'cache.properties ends at {years[-1]}, but its data is from {dates["modified"].year}: '
                              'the later years would be missing')
    return values['lastModifiedDate'], years, dates


def depcheck_verify_nvd(feed):
    """Check every NVD file against its own `.meta`: packed size, unpacked size and SHA-256, and the `.meta`'s date against
    cache.properties'. Returns `(as_of, checksums)`; `checksums` maps each file name to the SHA-256 of the file as stored."""
    as_of, years, dates = depcheck_read_cache(feed)
    checksums = {'cache.properties': _sha256_file(os.path.join(feed, 'cache.properties'))}
    for key in [str(year) for year in years] + ['modified']:
        gz = f'{DEPCHECK_FEED_PREFIX}{key}.json.gz'
        meta_name = f'{DEPCHECK_FEED_PREFIX}{key}.meta'
        gz_path, meta_path = os.path.join(feed, gz), os.path.join(feed, meta_name)
        if not os.path.isfile(gz_path) or not os.path.isfile(meta_path):
            raise DepcheckRefused(f'{gz} or {meta_name} is missing from the feed')
        meta = _read_meta(meta_path)
        if meta['moment'] != dates[key]:
            raise DepcheckRefused(f'cache.properties dates {key} {dates[key]:%Y-%m-%dT%H:%M:%SZ}, but {meta_name} says '
                                  f'{meta["moment"]:%Y-%m-%dT%H:%M:%SZ}')
        if os.path.getsize(gz_path) != meta['gzSize']:
            raise DepcheckRefused(f'{gz} is {os.path.getsize(gz_path)} bytes, its .meta says {meta["gzSize"]}')
        digest, size = _unpacked_stats(gz_path)
        if size != meta['size'] or digest != meta['sha256']:
            raise DepcheckRefused(f'{gz} does not unpack to the size and SHA-256 its .meta names')
        checksums[gz] = _sha256_file(gz_path)
        checksums[meta_name] = _sha256_file(meta_path)
    return as_of, checksums


def _no_doctype(data):
    """Plain UTF-8 text, well-formed XML, no document type declaration and no entity: the suppressions file needs none.
    A byte order mark or a NUL is refused first: a UTF-16 document slips past a text search for `<!DOCTYPE`, while expat
    detects its encoding and expands the entity (F5)."""
    name = DEPCHECK_SUPPRESSIONS_FILE
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise DepcheckRefused(f'{name} is not UTF-8 text') from exc
    if text.startswith('\ufeff') or '\x00' in text:
        raise DepcheckRefused(f'{name} has a byte order mark or a NUL')
    parser = expat.ParserCreate()

    def refuse(*_args):
        raise DepcheckRefused(f'{name} declares a document type or an entity')
    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    try:
        parser.Parse(data, True)
    except expat.ExpatError as exc:
        raise DepcheckRefused(f'{name} is not well-formed XML') from exc


def depcheck_check_small_files(feed):
    """Check the KEV, RetireJS and suppressions files for what they are; returns `({name: sha256}, kev_catalog)`."""
    checksums = {}
    kev = _read_small(os.path.join(feed, DEPCHECK_KEV_FILE), DEPCHECK_MAX_JSON)
    retire = _read_small(os.path.join(feed, DEPCHECK_RETIREJS_FILE), DEPCHECK_MAX_JSON)
    suppressions = _read_small(os.path.join(feed, DEPCHECK_SUPPRESSIONS_FILE), DEPCHECK_MAX_XML)
    try:
        catalog = json.loads(kev)
        repository = json.loads(retire)
    except ValueError as exc:
        raise DepcheckRefused(f'the KEV or RetireJS file is not JSON: {exc}') from exc
    except RecursionError as exc:       # nested far past anything real: a refusal, not a traceback (F6)
        raise DepcheckRefused('the KEV or RetireJS file is nested too deeply to be what it should be') from exc
    if not isinstance(catalog, dict) or not isinstance(catalog.get('vulnerabilities'), list):
        raise DepcheckRefused(f'{DEPCHECK_KEV_FILE} is not a KEV catalog (no vulnerabilities list)')
    if not isinstance(repository, dict) or not repository:
        raise DepcheckRefused(f'{DEPCHECK_RETIREJS_FILE} is not a RetireJS repository (an object of libraries)')
    _no_doctype(suppressions)
    for name, data in ((DEPCHECK_KEV_FILE, kev), (DEPCHECK_RETIREJS_FILE, retire), (DEPCHECK_SUPPRESSIONS_FILE, suppressions)):
        checksums[name] = hashlib.sha256(data).hexdigest()
    version = str(catalog.get('catalogVersion') or '')[:40]
    released = str(catalog.get('dateReleased') or '')[:40]
    return checksums, ' '.join(part for part in (version, released) if part) or None


def depcheck_read_feed_manifest(feed):
    """`feed-manifest.json` of the feed directory, which `export_scanner_db.py --depcheck` writes last: `{"schema": 1,
    "sequence": <int>, "kind", "snapshot_sequence", "as_of", "files": {name: sha256}}`. Required (Q1, organizer, 2026-10-10): it
    is the only thing that ties the KEV, RetireJS and suppressions files, which no `.meta` covers, to the package they came
    from. Absent or malformed: DepcheckRefused, because a half-readable manifest checks nothing."""
    path = os.path.join(feed, DEPCHECK_MANIFEST_FILE)
    if not os.path.exists(path):
        raise DepcheckRefused(f'{DEPCHECK_MANIFEST_FILE} is missing from the feed: fill the volume with the current '
                              'export_scanner_db.py --depcheck')
    try:
        manifest = json.loads(_read_small(path, DEPCHECK_MAX_JSON))
    except (ValueError, RecursionError) as exc:
        raise DepcheckRefused(f'{DEPCHECK_MANIFEST_FILE} is not JSON') from exc
    files = manifest.get('files') if isinstance(manifest, dict) else None
    sequence = manifest.get('sequence') if isinstance(manifest, dict) else None
    if not isinstance(files, dict) or not files or not all(
            isinstance(name, str) and name == os.path.basename(name) and name not in ('', '.', '..')
            and isinstance(digest, str) and _SHA256.fullmatch(digest) for name, digest in files.items()):
        raise DepcheckRefused(f'{DEPCHECK_MANIFEST_FILE} must name plain file names with their SHA-256')
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
        raise DepcheckRefused(f'{DEPCHECK_MANIFEST_FILE} has no sequence that is a whole number')
    as_of = manifest.get('as_of')
    if as_of is not None and not isinstance(as_of, str):
        raise DepcheckRefused(f'{DEPCHECK_MANIFEST_FILE} has an as_of that is not a time')
    return sequence, files, as_of


def depcheck_verify_feed(feed):
    """Everything the updater requires of the feed directory, or DepcheckRefused. Returns the facts `updated.json` records:
    `nvd_as_of`, `kev_catalog`, `checksums` (SHA-256 of every file used, as stored), `feed_sequence`.

    Every file the updater reads must be listed in `feed-manifest.json` with the digest it has, so the KEV, RetireJS and
    suppressions files are the package's and not whatever lay on the volume; a file listed but absent is refused too."""
    sequence, listed, manifest_as_of = depcheck_read_feed_manifest(feed)
    as_of, checksums = depcheck_verify_nvd(feed)
    small, catalog = depcheck_check_small_files(feed)
    checksums.update(small)
    if manifest_as_of is not None and manifest_as_of != as_of:
        raise DepcheckRefused(f'{DEPCHECK_MANIFEST_FILE} says NVD data as of {manifest_as_of}, cache.properties says {as_of}')
    unlisted = sorted(name for name in checksums if name not in listed)
    if unlisted:
        raise DepcheckRefused(f'{", ".join(unlisted[:3])}{"..." if len(unlisted) > 3 else ""} '
                              f'{"is" if len(unlisted) == 1 else "are"} read but not listed in {DEPCHECK_MANIFEST_FILE}: '
                              'a file the export did not write')
    for name, expected in sorted(listed.items()):
        path = os.path.join(feed, name)
        actual = checksums.get(name) or (_sha256_file(path) if os.path.isfile(path) else None)
        if actual != expected:
            raise DepcheckRefused(f'{name} does not match the SHA-256 in {DEPCHECK_MANIFEST_FILE}'
                                  if actual else f'{name} is listed in {DEPCHECK_MANIFEST_FILE} but not in the feed')
    return {'nvd_as_of': as_of, 'kev_catalog': catalog, 'checksums': dict(sorted(checksums.items())),
            'feed_sequence': sequence}


def depcheck_properties(path):
    """The property file the updater passes with -P. Everything in it is also a command-line flag below; it adds the one
    thing no flag sets, `kev.check.validforhours=0` (DC skips the KEV update inside 24 hours of the last one, and a
    daily rebuild of a changed feed must not)."""
    lines = ['kev.check.validforhours=0',
             'updater.versioncheck.enabled=false',
             'analyzer.central.enabled=false',
             'analyzer.ossindex.enabled=false',
             'analyzer.node.audit.enabled=false',
             'analyzer.yarn.audit.enabled=false',
             'analyzer.pnpm.audit.enabled=false',
             'analyzer.nexus.enabled=false',
             'analyzer.artifactory.enabled=false']
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(lines) + '\n')
    return path


def depcheck_update_argv(home, data, feed_uri, properties):
    """The Dependency-Check command line: an update from files, with every other source off. `feed_uri` is the feed
    directory as a `file:` address. No proxy option, no credential option, no address that is not `file:`."""
    return [
        os.path.join(home, 'bin', 'dependency-check.sh'),
        '--updateonly', '--data', data, '--propertyfile', properties,
        '--nvdValidForHours', '0',
        '--nvdDatafeed', f'{feed_uri}/{DEPCHECK_FEED_PREFIX}{{0}}.json.gz',
        '--kevURL', f'{feed_uri}/{DEPCHECK_KEV_FILE}',
        '--retireJsUrl', f'{feed_uri}/{DEPCHECK_RETIREJS_FILE}', '--retireJsForceUpdate',
        '--hostedSuppressionsUrl', f'{feed_uri}/{DEPCHECK_SUPPRESSIONS_FILE}', '--hostedSuppressionsForceUpdate',
        '--disableCentral', '--disableOssIndex', '--disableNodeAudit', '--disableYarnAudit', '--disablePnpmAudit',
        '--disableVersionCheck',
    ]


def depcheck_probe_argv(home, data, target, out):
    """A `--noupdate` scan of one harmless file: it makes DC open the new database exactly as a scan will, and its report
    says which engine and which NVD date the database holds."""
    return [
        os.path.join(home, 'bin', 'dependency-check.sh'),
        '--noupdate', '--data', data, '--scan', target, '--format', 'JSON', '--out', out,
        '--disableCentral', '--disableOssIndex', '--disableNodeAudit', '--disableYarnAudit', '--disablePnpmAudit',
        '--disableVersionCheck',
    ]


def _assert_no_network(argv, properties_path=None):
    """The updater's own guard, before anything starts: no http(s) address in the arguments or the property file, and
    no proxy option."""
    for arg in argv:
        if re.search(r'(?i)https?:', arg) or arg.lower().startswith(('--proxy', '--nonproxy', '--nvdapi', '--nvdbearer')):
            raise DepcheckRefused(f'refusing to start with a network argument: {arg[:60]}')
        if ('://' in arg or re.match(r'(?i)^[a-z][a-z0-9+.-]*:', arg)) and not arg.startswith('file:///'):
            raise DepcheckRefused(f'refusing to start with an address that is not file:///: {arg[:60]}')
    if properties_path:
        with open(properties_path, encoding='utf-8') as handle:
            if re.search(r'(?i)https?:|proxy', handle.read()):
                raise DepcheckRefused('refusing to start: the property file names a network address or proxy')


def depcheck_environment(work, java_opts):
    """The child's whole environment: a PATH, a private HOME and temp directory on the volume, Java's memory options.
    Nothing is inherited, so no `JAVA_TOOL_OPTIONS` or `HTTPS_PROXY` of the pod reaches Java."""
    options = (java_opts or DEPCHECK_DEFAULT_JAVA_OPTS).split()
    for option in options:
        if not _JAVA_OPT_ALLOWED.match(option):
            raise DepcheckRefused(f'Java option {option!r} is not a memory option; only -Xmx, -Xms, -Xss and '
                                  '-XX:MaxRAMPercentage are accepted')
    tmp = os.path.join(work, 'tmp')
    os.makedirs(tmp, exist_ok=True)
    env = {'PATH': os.environ.get('PATH') or '/usr/bin:/bin', 'HOME': work, 'LANG': 'C.UTF-8',
           'JAVA_OPTS': ' '.join(options + [f'-Djava.io.tmpdir={tmp}'])}
    if os.environ.get('JAVA_HOME'):
        env['JAVA_HOME'] = os.environ['JAVA_HOME']
    return env


def _run_depcheck(argv, env, timeout):
    """Run Dependency-Check with its output going to this container's log, line by line. Returns `(exit code, the
    lines that name an http(s) address)`. A run over `timeout` seconds is killed and is a failure."""
    try:
        process = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, text=True, errors='replace')
    except OSError as exc:
        raise DepcheckFailed(f'cannot start {argv[0]}: {exc.strerror or exc}') from exc
    expired = threading.Event()

    def kill():
        expired.set()
        process.kill()
    timer = threading.Timer(timeout, kill)
    timer.start()
    network = []
    try:
        with process.stdout:
            for line in process.stdout:
                print(line, end='', file=sys.stderr, flush=True)
                if _NETWORK_IN_LOG.search(line) and not _BANNER_LINK.match(line) and len(network) < 5:
                    network.append(line.strip()[:200])
        code = process.wait()
    finally:
        timer.cancel()
    if expired.is_set():
        raise DepcheckFailed(f'Dependency-Check was still running after {timeout} seconds and was stopped')
    return code, network


def _exchange_directories(first, second):
    """Swap two directories in one step (renameat2 with RENAME_EXCHANGE); False when this system or file system cannot."""
    try:
        function = ctypes.CDLL(None, use_errno=True).renameat2
    except (OSError, AttributeError):
        return False
    function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    function.restype = ctypes.c_int
    return function(-100, os.fsencode(first), -100, os.fsencode(second), 2) == 0


def depcheck_swap(base):
    """Make `data.new` the database. The previous `data` is kept as `data.old` until the next run replaces it.

    With RENAME_EXCHANGE the two directories change places in a single step, so a reader never finds `data` missing.
    Without it (an old kernel, a file system that cannot) the previous one is moved aside first and moved back if the
    second move fails; a reader that starts in between sees no `data` and fails, which is what it does for a volume
    that was never built.
    """
    new, current, old = (os.path.join(base, name) for name in ('data.new', 'data', 'data.old'))
    shutil.rmtree(old, ignore_errors=True)
    if not os.path.isdir(current):
        os.rename(new, current)
        return 'first build'
    if _exchange_directories(new, current):
        os.rename(new, old)                       # `data.new` now holds the previous database
        return 'exchanged'
    os.rename(current, old)
    try:
        os.rename(new, current)
    except OSError:
        os.rename(old, current)
        raise
    return 'renamed'


def _previous_state(data):
    path = os.path.join(data, 'updated.json')
    try:
        with open(path, encoding='utf-8') as handle:
            state = json.load(handle)
    except (OSError, ValueError):
        return None
    return state if isinstance(state, dict) and os.path.isfile(os.path.join(data, 'odc.mv.db')) else None


def depcheck_verify_result(home, data, work, facts, installed, env):
    """Check the database DC wrote before it is swapped in: the copied files are the feed's, and a `--noupdate` scan of a
    harmless file opens it with the same engine and reports the NVD date the feed carries."""
    mv = os.path.join(data, 'odc.mv.db')
    if not os.path.isfile(mv) or os.path.getsize(mv) == 0:
        raise DepcheckFailed('Dependency-Check wrote no database (odc.mv.db is missing or empty)')
    for name in (DEPCHECK_RETIREJS_FILE, DEPCHECK_SUPPRESSIONS_FILE):
        path = os.path.join(data, name)
        if not os.path.isfile(path) or _sha256_file(path) != facts['checksums'][name]:
            raise DepcheckFailed(f'{name} in the new database is missing or is not the feed\'s file')
    probe = os.path.join(work, 'probe')
    out = os.path.join(work, 'probe-report')
    os.makedirs(probe, exist_ok=True)
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(probe, 'README.txt'), 'w', encoding='utf-8') as handle:
        handle.write('depcheck-update verification\n')
    argv = depcheck_probe_argv(home, data, probe, out)
    _assert_no_network(argv)
    code, network = _run_depcheck(argv, env, DEPCHECK_TIMEOUT_SECONDS)
    if network:
        raise DepcheckFailed(f'the verification scan named a network address: {network[0]}')
    report = os.path.join(out, 'dependency-check-report.json')
    if code != 0 or not os.path.isfile(report):
        raise DepcheckFailed(f'the verification scan of the new database exited {code}')
    try:
        with open(report, encoding='utf-8') as handle:
            info = json.load(handle).get('scanInfo') or {}
    except (OSError, ValueError) as exc:
        raise DepcheckFailed('the verification scan wrote no readable report') from exc
    if info.get('engineVersion') != installed:
        raise DepcheckFailed(f'the verification scan ran engine {info.get("engineVersion")!r}, expected {installed!r}')
    sources = {item.get('name'): item.get('timestamp') for item in info.get('dataSource') or [] if isinstance(item, dict)}
    if sources.get('NVD Cache Last Modified') != facts['nvd_as_of']:
        raise DepcheckFailed(f'the new database says NVD data as of {sources.get("NVD Cache Last Modified")!r}, '
                             f'the feed says {facts["nvd_as_of"]!r}')
    for leftover in glob.glob(os.path.join(data, '*.lock.db')) + glob.glob(os.path.join(data, '*.trace.db')):
        os.remove(leftover)


def depcheck_update(argv):
    parser = argparse.ArgumentParser(
        prog='runner.py depcheck-update',
        description="Build Dependency-Check's database on the scanner database volume from the intel feed's files in "
                    '<volume>/depcheck/feed/. Reads files only: no network address is used.')
    parser.add_argument('--volume', default=DEPCHECK_VOLUME, help=f'the scanner database volume (default {DEPCHECK_VOLUME})')
    parser.add_argument('--dependency-check-home', default=DEPCHECK_HOME, help=f'default {DEPCHECK_HOME}')
    parser.add_argument('--java-opts', default=os.environ.get('DEPCHECK_UPDATE_JAVA_OPTS'),
                        help=f'memory options for the JVM (default {DEPCHECK_DEFAULT_JAVA_OPTS}; '
                             '$DEPCHECK_UPDATE_JAVA_OPTS); only -Xmx, -Xms, -Xss and -XX:MaxRAMPercentage')
    parser.add_argument('--timeout', type=int, default=DEPCHECK_TIMEOUT_SECONDS, help='seconds before a run is stopped')
    parser.add_argument('--rebuild', action='store_true',
                        help='build from the feed alone, not on top of the current database, and even if nothing changed')
    args = parser.parse_args(argv)
    try:
        return _depcheck_update(args)
    except DepcheckRefused as exc:
        _log(f'refused: {exc}')
        return DEPCHECK_EXIT_REFUSED
    except DepcheckFailed as exc:
        _log(f'failed: {exc}; the database in use is unchanged')
        return DEPCHECK_EXIT_FAILED


def _depcheck_update(args):
    started = time.time()
    installed = depcheck_check_version(args.dependency_check_home, os.environ)
    base, feed = depcheck_check_volume(args.volume)
    facts = depcheck_verify_feed(feed)
    data, staging, work = (os.path.join(base, name) for name in ('data', 'data.new', 'work'))
    lock = open(os.path.join(base, '.update.lock'), 'a+')
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise DepcheckRefused('another depcheck-update holds the lock on this volume') from exc
        previous = None if args.rebuild else _previous_state(data)
        if previous and previous.get('dc_version') == installed and previous.get('checksums') == facts['checksums']:
            _log(f'the database is already built from this feed (NVD data as of {previous.get("nvd_as_of")}); nothing to do')
            return DEPCHECK_EXIT_OK
        shutil.rmtree(staging, ignore_errors=True)
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work)
        try:
            # Build on top of the current database only when the same Dependency-Check wrote it: its format follows the
            # version. The yearly files are loaded again when it is more than seven days old, `modified` always.
            if previous and previous.get('dc_version') == installed:
                shutil.copytree(data, staging, ignore=shutil.ignore_patterns('updated.json', '*.lock.db', '*.trace.db'))
                _log(f'updating the database built on {previous.get("built_at")} (NVD data as of {previous.get("nvd_as_of")})')
            else:
                os.makedirs(staging)
                _log('building the database from the feed alone' + (' (--rebuild)' if args.rebuild else ''))
            properties = depcheck_properties(os.path.join(work, 'dependency-check.properties'))
            feed_uri = Path(os.path.abspath(feed)).as_uri()
            command = depcheck_update_argv(args.dependency_check_home, staging, feed_uri, properties)
            _assert_no_network(command, properties)
            env = depcheck_environment(work, args.java_opts)
            code, network = _run_depcheck(command, env, args.timeout)
            if network:
                raise DepcheckFailed(f'Dependency-Check named a network address in its log: {network[0]}')
            if code != 0:
                raise DepcheckFailed(f'Dependency-Check exited {code}')
            depcheck_verify_result(args.dependency_check_home, staging, work, facts, installed, env)
            state = {'schema': 1, 'dc_version': installed,
                     'built_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                     'nvd_as_of': facts['nvd_as_of'], 'kev_catalog': facts['kev_catalog'],
                     'retirejs_sha256': facts['checksums'][DEPCHECK_RETIREJS_FILE],
                     'suppressions_sha256': facts['checksums'][DEPCHECK_SUPPRESSIONS_FILE],
                     'feed_sequence': facts['feed_sequence'], 'checksums': facts['checksums']}
            with open(os.path.join(staging, 'updated.json'), 'w', encoding='utf-8') as handle:
                json.dump(state, handle, indent=2, sort_keys=True)
                handle.write('\n')
            how = depcheck_swap(base)
        except OSError as exc:
            raise DepcheckFailed(f'the volume could not be written: {exc.strerror or exc}') from exc
        finally:
            shutil.rmtree(work, ignore_errors=True)
            shutil.rmtree(staging, ignore_errors=True)       # after a swap by exchange this is the old copy's name; it is gone
        _log(f'done in {round(time.time() - started)} s ({how}): {data}, NVD data as of {facts["nvd_as_of"]}, '
             f'Dependency-Check {installed}')
        return DEPCHECK_EXIT_OK
    finally:
        lock.close()


# -- content-index (ADV-15 step d) ------------------------------------------------------------------------------
#
# `content-index` writes the file lists of the artifacts a scan report names, read from the build's own caches, as the
# `content_index` upload of API v3 (docs/import-api-v3.md, "Content index"; the server reads it with
# services/scan_content_index_service.py). It runs where the build cache is: a CI job after the build, not the
# manual-scan pod, whose checkout is never built. Standard library only, like the rest of this file.
#
# Only packages the report names with a vulnerability are looked up, and only artifacts the job really holds are
# listed: a package that is not found has no line (a line with no entries would read as "no code").

#: The server's limits, kept equal to services/scan_content_index_service.py by tests/test_adv_15_content_index_collector.py.
INDEX_MAX_ARTIFACTS = 5_000
INDEX_MAX_ENTRIES = 200_000
INDEX_MAX_LINE_BYTES = 32 * 1024 * 1024
INDEX_MAX_UNPACKED_BYTES = 512 * 1024 * 1024
INDEX_MAX_PACKAGE_CHARS = 300
INDEX_MAX_VERSION_CHARS = 100
#: How many names a "not found" or "skipped" line quotes.
INDEX_NAMED = 20
#: How deep below --root the Python site-packages directories are looked for.
SITE_PACKAGES_DEPTH = 6

INDEX_FORMATS = ('auto', 'trivy', 'osv', 'grype', 'dependency-check', 'cyclonedx', 'gitlab', 'pip-audit', 'npm-audit')

_SAFE_PART = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.+~-]*$')
_NPM_NAME = re.compile(r'^(@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$')
_TRIVY_TYPES = {'jar': 'maven', 'pom': 'maven', 'gradle': 'maven', 'pip': 'pypi', 'pipenv': 'pypi', 'poetry': 'pypi',
                'uv': 'pypi', 'python-pkg': 'pypi', 'npm': 'npm', 'yarn': 'npm', 'pnpm': 'npm', 'bun': 'npm',
                'node-pkg': 'npm'}
_ECOSYSTEM_NAMES = {'maven': 'maven', 'pypi': 'pypi', 'npm': 'npm'}
_GITLAB_MANAGERS = {'maven': 'maven', 'gradle': 'maven', 'sbt': 'maven', 'npm': 'npm', 'yarn': 'npm', 'pnpm': 'npm',
                    'pip': 'pypi', 'pipenv': 'pypi', 'poetry': 'pypi', 'setuptools': 'pypi', 'uv': 'pypi'}
_GITLAB_FILES = (('pom.xml', 'maven'), ('build.gradle', 'maven'), ('build.gradle.kts', 'maven'),
                 ('gradle.lockfile', 'maven'), ('build.sbt', 'maven'), ('package-lock.json', 'npm'),
                 ('yarn.lock', 'npm'), ('pnpm-lock.yaml', 'npm'), ('package.json', 'npm'),
                 ('requirements.txt', 'pypi'), ('pipfile.lock', 'pypi'), ('poetry.lock', 'pypi'),
                 ('setup.py', 'pypi'), ('pyproject.toml', 'pypi'), ('uv.lock', 'pypi'))


class IndexReportError(Exception):
    """The report cannot be read as the format asked for; the message says why."""


class _Skip(Exception):
    """One artifact cannot be listed (over the server's limits, unreadable, ambiguous); the message says why."""


class Wanted:
    """A package a report names: ecosystem, package (`group:artifact`, a PyPI or npm name), version and the file
    system paths the report gave for it (Trivy's PkgPath, Grype's location, Dependency-Check's filePath)."""

    def __init__(self, ecosystem, package, version, hints=()):
        self.ecosystem = ecosystem
        self.package = package
        self.version = version
        self.hints = [hint for hint in hints if isinstance(hint, str) and hint]

    @property
    def key(self):
        return (self.ecosystem, _pypi_key(self.package) if self.ecosystem == 'pypi' else self.package, self.version)


def _pypi_key(name):
    return re.sub(r'[-_.]+', '-', name or '').lower()


def _clean_text(value):
    return value.strip() if isinstance(value, str) else ''


def parse_purl(text):
    """(ecosystem, package, version) of a Package URL for Maven, PyPI and npm, else None."""
    if not isinstance(text, str) or not text.startswith('pkg:'):
        return None
    body = text[4:].split('#', 1)[0].split('?', 1)[0]
    kind, _, rest = body.partition('/')
    namespace, _, last = rest.rpartition('/')
    name, _, version = last.partition('@')
    kind, namespace, name, version = kind.lower(), unquote(namespace), unquote(name), unquote(version)
    if not name or not version:
        return None
    if kind == 'maven':
        return ('maven', f'{namespace}:{name}', version) if namespace else None
    if kind == 'pypi':
        return 'pypi', name, version
    if kind == 'npm':
        return 'npm', f'{namespace}/{name}' if namespace else name, version
    return None


def _wanted_from_purl(purl, hints=()):
    parsed = parse_purl(purl)
    return Wanted(*parsed, hints=hints) if parsed else None


def _items(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _packages_trivy(data):
    out = []
    for result in _items(data.get('Results')):
        ecosystem = _TRIVY_TYPES.get(result.get('Type'))
        for vuln in _items(result.get('Vulnerabilities')):
            hints = [vuln.get('PkgPath')]
            name, version = _clean_text(vuln.get('PkgName')), _clean_text(vuln.get('InstalledVersion'))
            purl = (vuln.get('PkgIdentifier') or {}).get('PURL') if isinstance(vuln.get('PkgIdentifier'), dict) else None
            wanted = None
            if ecosystem and name and version and (ecosystem != 'maven' or ':' in name):
                wanted = Wanted(ecosystem, name, version, hints)
            if wanted is None:
                wanted = _wanted_from_purl(purl, hints)
            if wanted:
                out.append(wanted)
    return out


def _packages_osv(data):
    out = []
    for result in _items(data.get('results')):
        for entry in _items(result.get('packages')):
            package = entry.get('package') if isinstance(entry.get('package'), dict) else {}
            ecosystem = _ECOSYSTEM_NAMES.get(_clean_text(package.get('ecosystem')).lower())
            name, version = _clean_text(package.get('name')), _clean_text(package.get('version'))
            if entry.get('vulnerabilities') and ecosystem and name and version:
                out.append(Wanted(ecosystem, name, version))
    return out


def _packages_grype(data):
    out = []
    for match in _items(data.get('matches')):
        artifact = match.get('artifact') if isinstance(match.get('artifact'), dict) else {}
        hints = [location.get('path') for location in _items(artifact.get('locations'))]
        metadata = artifact.get('metadata') if isinstance(artifact.get('metadata'), dict) else {}
        hints.append(metadata.get('virtualPath'))
        wanted = _wanted_from_purl(artifact.get('purl'), hints)
        if wanted is None:
            ecosystem = {'python': 'pypi', 'npm': 'npm'}.get(artifact.get('type'))
            name, version = _clean_text(artifact.get('name')), _clean_text(artifact.get('version'))
            wanted = Wanted(ecosystem, name, version, hints) if ecosystem and name and version else None
        if wanted:
            out.append(wanted)
    return out


def _packages_dependency_check(data):
    out = []
    for dependency in _items(data.get('dependencies')):
        if not (dependency.get('vulnerabilities') or dependency.get('vulnerabilityIds')):
            continue
        for package in _items(dependency.get('packages')):
            wanted = _wanted_from_purl(package.get('id'), [dependency.get('filePath')])
            if wanted:
                out.append(wanted)
    return out


def _packages_cyclonedx(data):
    refs = {component.get('bom-ref'): component for component in _items(data.get('components'))
            if component.get('bom-ref')}
    out = []
    for vuln in _items(data.get('vulnerabilities')):
        for affect in _items(vuln.get('affects')):
            component = refs.get(affect.get('ref'))
            wanted = _wanted_from_purl((component or {}).get('purl') or affect.get('ref'))
            if wanted:
                out.append(wanted)
    return out


def _packages_gitlab(data):
    managers = {}
    for entry in _items(data.get('dependency_files')):
        manager = _GITLAB_MANAGERS.get(_clean_text(entry.get('package_manager')).lower())
        if manager and entry.get('path'):
            managers[entry['path']] = manager
    out = []
    for vuln in _items(data.get('vulnerabilities')):
        location = vuln.get('location') if isinstance(vuln.get('location'), dict) else {}
        dependency = location.get('dependency') if isinstance(location.get('dependency'), dict) else {}
        package = dependency.get('package') if isinstance(dependency.get('package'), dict) else {}
        name, version = _clean_text(package.get('name')), _clean_text(dependency.get('version'))
        file_name = _clean_text(location.get('file'))
        ecosystem = managers.get(file_name) or next(
            (eco for suffix, eco in _GITLAB_FILES if os.path.basename(file_name).lower() == suffix), None)
        if ecosystem and name and version:
            out.append(Wanted(ecosystem, name, version))
    return out


def _packages_pip_audit(data):
    dependencies = data.get('dependencies') if isinstance(data, dict) else data
    return [Wanted('pypi', _clean_text(item.get('name')), _clean_text(item.get('version')))
            for item in _items(dependencies)
            if item.get('vulns') and _clean_text(item.get('name')) and _clean_text(item.get('version'))]


def _packages_npm_audit(data):
    """npm audit v7 names a package and the paths it sits at (`nodes`), not its version: that is read from the
    installed package.json when the package is looked up."""
    out = []
    vulnerabilities = data.get('vulnerabilities') if isinstance(data.get('vulnerabilities'), dict) else {}
    for name, entry in vulnerabilities.items():
        if isinstance(entry, dict) and _clean_text(name):
            out.append(Wanted('npm', name.strip(), None, entry.get('nodes') if isinstance(entry.get('nodes'), list) else []))
    return out


_READERS = {'trivy': _packages_trivy, 'osv': _packages_osv, 'grype': _packages_grype,
            'dependency-check': _packages_dependency_check, 'cyclonedx': _packages_cyclonedx,
            'gitlab': _packages_gitlab, 'pip-audit': _packages_pip_audit, 'npm-audit': _packages_npm_audit}


def detect_report_format(data):
    """Which scanner wrote this report (a parsed JSON document), or None."""
    if isinstance(data, list):
        return 'pip-audit' if all(isinstance(item, dict) and 'name' in item for item in data) else None
    if not isinstance(data, dict):
        return None
    if data.get('bomFormat') == 'CycloneDX':
        return 'cyclonedx'
    if 'Results' in data or ('ArtifactName' in data and 'SchemaVersion' in data):
        return 'trivy'
    if isinstance(data.get('matches'), list) and 'descriptor' in data:
        return 'grype'
    if 'auditReportVersion' in data:
        return 'npm-audit'
    if isinstance(data.get('dependencies'), list):
        return 'dependency-check' if ('scanInfo' in data or 'projectInfo' in data) else 'pip-audit'
    if isinstance(data.get('vulnerabilities'), list) and 'scan' in data:
        return 'gitlab'
    if isinstance(data.get('results'), list):
        return 'osv'
    return None


def _merged(packages):
    """One `Wanted` per ecosystem, name and version (the paths of all merged), in a fixed order."""
    unique = {}
    for wanted in packages:
        known = unique.setdefault(wanted.key, wanted)
        known.hints += [hint for hint in wanted.hints if hint not in known.hints]
    return sorted(unique.values(), key=lambda w: (w.ecosystem, w.package, w.version or ''))


def read_report_packages(path, report_format='auto'):
    """The packages (`Wanted`, one per ecosystem, name and version, hints merged) a JSON scan report names with a
    vulnerability. Raises IndexReportError."""
    try:
        with open(path, 'rb') as handle:
            data = json.load(handle)
    except OSError as exc:
        raise IndexReportError(f'{path}: {exc.strerror or exc}')
    except ValueError:
        raise IndexReportError(f'{path} is not JSON: only the JSON report formats are read (a CycloneDX XML BOM is not).')
    if report_format == 'auto':
        report_format = detect_report_format(data)
        if report_format is None:
            raise IndexReportError(f'{path}: the report format is not recognised; pass --format ({", ".join(INDEX_FORMATS[1:])}).')
    return _merged(_READERS[report_format](data))


# -- looking an artifact up ------------------------------------------------------------------------------------------

def _file_sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _usable_names(names):
    """The names the server can read: non-empty, UTF-8 (a file name with stray bytes is left out)."""
    out = []
    for name in names:
        if not name:
            continue
        try:
            name.encode('utf-8')
        except UnicodeEncodeError:
            continue
        out.append(name)
    return out


def _check_count(count):
    if count > INDEX_MAX_ENTRIES:
        raise _Skip(f'{count} files, above the limit of {INDEX_MAX_ENTRIES} per artifact')


def _hint_paths(hint, root):
    """Where a path a report gave may be on this machine: as it is, and below the checkout (a container's `/app/x`)."""
    out = [hint] if os.path.isabs(hint) else [os.path.join(root, hint)]
    if os.path.isabs(hint):
        out.append(os.path.join(root, hint.lstrip('/')))
    return out


def _safe_parts(*parts):
    return all(_SAFE_PART.match(part or '') for part in parts)


def find_maven_jar(wanted, root, m2, gradle):
    """The jar of a Maven coordinate: the path the report gave when it is that jar, then ~/.m2, then the Gradle cache.
    None when this machine does not hold it; raises _Skip when the Gradle cache holds two different jars of it."""
    group, _, artifact = wanted.package.partition(':')
    version = wanted.version
    if not _safe_parts(*group.split('.'), artifact, version):
        return None
    jar = f'{artifact}-{version}.jar'
    for hint in wanted.hints:
        # Only a file named for the coordinate: Trivy names the outer jar for a package inside a fat jar, and its
        # file list is not that package's.
        if os.path.basename(hint) == jar:
            for path in _hint_paths(hint, root):
                if os.path.isfile(path):
                    return path
    if m2:
        path = os.path.join(m2, *group.split('.'), artifact, version, jar)
        if os.path.isfile(path):
            return path
    if gradle:
        base = os.path.join(gradle, group, artifact, version)
        found = []
        if os.path.isdir(base):
            for entry in sorted(os.listdir(base)):
                path = os.path.join(base, entry, jar)
                if os.path.isfile(path):
                    found.append(path)
        if len(found) > 1 and len({_file_sha256(path) for path in found}) > 1:
            raise _Skip('two different jars of this version in the Gradle cache')
        if found:
            return found[0]
    return None


def list_jar(path):
    """(sha256, raw member names) of a jar, like `unzip -Z1`."""
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
    except (zipfile.BadZipFile, OSError) as exc:
        raise _Skip(f'not readable as a jar ({exc.__class__.__name__})')
    _check_count(len(names))
    return _file_sha256(path), _usable_names(names)


def _same_pypi_version(left, right):
    def parts(text):
        pieces = text.strip().lower().lstrip('v').split('.')
        while len(pieces) > 1 and pieces[-1] == '0':
            pieces.pop()
        return pieces
    return parts(left) == parts(right)


class SitePackages:
    """The installed distributions of some site-packages directories: (name, version) -> the .dist-info directory."""

    def __init__(self, directories):
        self.directories = [d for d in directories if os.path.isdir(d)]
        self._index = None

    def _build(self):
        self._index = {}
        for directory in self.directories:
            try:
                entries = sorted(os.listdir(directory))
            except OSError:
                continue
            for entry in entries:
                if entry.endswith('.dist-info') and '-' in entry:
                    name, _, version = entry[:-len('.dist-info')].rpartition('-')
                    self._index.setdefault(_pypi_key(name), []).append((version, os.path.join(directory, entry)))

    def find(self, name, version):
        if self._index is None:
            self._build()
        for known_version, path in self._index.get(_pypi_key(name), []):
            if _same_pypi_version(known_version, version) and os.path.isfile(os.path.join(path, 'RECORD')):
                return path
        return None


def find_dist_info(wanted, root, site_packages):
    for hint in wanted.hints:           # Trivy's PkgPath for an installed package: <site-packages>/<n>-<v>.dist-info/METADATA
        for path in _hint_paths(hint, root):
            directory = path if path.endswith('.dist-info') else os.path.dirname(path)
            if directory.endswith('.dist-info') and os.path.isfile(os.path.join(directory, 'RECORD')):
                name, _, version = os.path.basename(directory)[:-len('.dist-info')].rpartition('-')
                if _pypi_key(name) == _pypi_key(wanted.package) and _same_pypi_version(version, wanted.version):
                    return directory
    return site_packages.find(wanted.package, wanted.version)


def list_record(dist_info):
    """The paths a RECORD names, relative to site-packages."""
    names = []
    with open(os.path.join(dist_info, 'RECORD'), newline='', encoding='utf-8', errors='replace') as handle:
        for row in csv.reader(handle):
            if row and row[0]:
                names.append(row[0])
                _check_count(len(names))
    return _usable_names(names)


def _read_json(path):
    try:
        with open(path, 'rb') as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def bundled_names(manifest):
    """`bundleDependencies` (or its older spelling): the dependencies a package ships inside itself (K7). `true`
    means all of its `dependencies`."""
    value = manifest.get('bundleDependencies', manifest.get('bundledDependencies'))
    if value is True:
        value = list((manifest.get('dependencies') or {}))
    return sorted({name for name in value if isinstance(name, str) and _NPM_NAME.match(name)}) \
        if isinstance(value, list) else []


def _list_npm_package(directory, prefix, names):
    """Every file under an installed npm package as `<prefix><relative path>`. A nested `node_modules` is read only for
    the package's own `bundleDependencies`: any other package that sits there was placed by the installer (a version
    that could not be deduplicated), is not in the package's tarball, and would read as bundled."""
    bundled = bundled_names(_read_json(os.path.join(directory, 'package.json')))
    pending = [(directory, '')]
    while pending:
        current, relative = pending.pop()
        with os.scandir(current) as scan:
            children = sorted(scan, key=lambda entry: entry.name)
        for child in children:
            if child.is_symlink():
                continue
            child_relative = f'{relative}{child.name}'
            if child.is_dir(follow_symlinks=False):
                if child.name == 'node_modules':
                    if not relative:
                        for dependency in bundled:
                            nested = os.path.join(child.path, *dependency.split('/'))
                            if os.path.isdir(nested) and not os.path.islink(nested):
                                _list_npm_package(nested, f'{prefix}node_modules/{dependency}/', names)
                    continue
                pending.append((child.path, child_relative + '/'))
            else:
                names.append(prefix + child_relative)
                _check_count(len(names))


def find_npm_package(wanted, root, node_modules):
    """(directory, version) of an installed npm package whose package.json names this package, at the version the report
    gave (any version, for an npm audit report that has none): the paths the report gave, then each node_modules."""
    candidates = []
    for hint in wanted.hints:
        for path in _hint_paths(hint, root):
            candidates.append(os.path.dirname(path) if os.path.basename(path) == 'package.json' else path)
    candidates += [os.path.join(directory, *wanted.package.split('/')) for directory in node_modules]
    for directory in candidates:
        manifest = _read_json(os.path.join(directory, 'package.json'))
        version = _clean_text(manifest.get('version'))
        if manifest.get('name') == wanted.package and version and wanted.version in (None, version):
            return directory, version
    return None, None


def list_npm(directory):
    """The names of an installed package as its tarball would list them, under `package/`."""
    names = []
    _list_npm_package(directory, 'package/', names)
    return _usable_names(names)


def discover_site_packages(root, environ):
    """Where installed Python distributions are likely to be: a virtual environment, the user site, and any
    site-packages or dist-packages directory under `root`."""
    found = []
    virtual_env = environ.get('VIRTUAL_ENV')
    if virtual_env:
        found += [os.path.join(virtual_env, 'lib', entry, 'site-packages')
                  for entry in sorted(_listdir(os.path.join(virtual_env, 'lib')))]
    home = os.path.expanduser('~')
    local = os.path.join(home, '.local', 'lib')
    found += [os.path.join(local, entry, 'site-packages') for entry in sorted(_listdir(local))]
    base_depth = root.rstrip(os.sep).count(os.sep)
    for directory, dirnames, _files in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in ('.git', 'node_modules'))
        if os.path.basename(directory) in ('site-packages', 'dist-packages'):
            found.append(directory)
            dirnames[:] = []
        elif directory.count(os.sep) - base_depth >= SITE_PACKAGES_DEPTH:
            dirnames[:] = []
    return found


def _listdir(path):
    try:
        return os.listdir(path)
    except OSError:
        return []


# -- the file ----------------------------------------------------------------------------------------------------------

def _line(wanted, version, sha256, names):
    record = {'ecosystem': wanted.ecosystem, 'package': wanted.package, 'version': version}
    if sha256:
        record['sha256'] = sha256
    record['entries'] = names
    return (json.dumps(record, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')


def _open_output(path, gzipped):
    """The index file: gzipped when asked (with no time or name in the header, so the same lists are the same bytes
    and a retried upload is an idempotent replay), else plain. Returns (the file to write to, the raw file or None)."""
    raw = open(path, 'wb')
    if not gzipped:
        return raw, None
    return gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0, compresslevel=6), raw


def build_content_index(packages, output, *, root, m2=None, gradle=None, site_packages=(), node_modules=()):
    """Write the lists of `packages` to `output`; returns the run's report (a dict of counts and names).

    Nothing is written when no package was found, so a pipeline can upload the file only when it exists. A package that
    is not found, or cannot be listed within the server's limits, is left out and named in the report.
    """
    # In a fixed order, so the same machine gives the same bytes and a retried upload is an idempotent replay.
    packages = _merged(packages)
    sites = SitePackages(site_packages)
    report = {'wanted': len(packages), 'listed': 0, 'not_found': [], 'skipped': [], 'by_ecosystem': {}}
    written = 0
    temporary = f'{output}.partial'
    os.makedirs(os.path.dirname(os.path.abspath(output)), exist_ok=True)
    sink, raw = _open_output(temporary, output.endswith('.gz'))
    try:
        for wanted in packages:
            if report['listed'] >= INDEX_MAX_ARTIFACTS:
                report['skipped'].append(f'{wanted.package}@{wanted.version}: over {INDEX_MAX_ARTIFACTS} artifacts')
                continue
            if (len(wanted.package) > INDEX_MAX_PACKAGE_CHARS or len(wanted.version or '') > INDEX_MAX_VERSION_CHARS
                    or (wanted.ecosystem == 'npm' and not _NPM_NAME.match(wanted.package))):
                report['skipped'].append(f'{wanted.package}@{wanted.version}: name or version not usable')
                continue
            label = f'{wanted.package}@{wanted.version or "?"}'
            try:
                found = _lookup(wanted, root, m2, gradle, sites, node_modules)
                if found is None:
                    report['not_found'].append(label)
                    continue
                version, sha256, names = found
                line = _line(wanted, version, sha256, names)
                if len(line) > INDEX_MAX_LINE_BYTES:
                    raise _Skip(f'a line of {len(line)} bytes, above {INDEX_MAX_LINE_BYTES}')
                if written + len(line) > INDEX_MAX_UNPACKED_BYTES:
                    raise _Skip(f'the file would pass {INDEX_MAX_UNPACKED_BYTES} bytes unpacked')
            except _Skip as exc:
                report['skipped'].append(f'{label}: {exc}')
                continue
            except OSError as exc:
                report['skipped'].append(f'{label}: {exc.strerror or exc}')
                continue
            sink.write(line)
            written += len(line)
            report['listed'] += 1
            report['by_ecosystem'][wanted.ecosystem] = report['by_ecosystem'].get(wanted.ecosystem, 0) + 1
    finally:
        sink.close()
        if raw is not None:
            raw.close()
    if report['listed']:
        os.replace(temporary, output)
    else:
        os.remove(temporary)
    return report


def _lookup(wanted, root, m2, gradle, sites, node_modules):
    """(version, sha256 or None, raw names) of one wanted package, or None when this machine does not hold it."""
    if wanted.ecosystem == 'maven':
        path = find_maven_jar(wanted, root, m2, gradle)
        if not path:
            return None
        sha256, names = list_jar(path)
        return wanted.version, sha256, names
    if wanted.ecosystem == 'pypi':
        directory = find_dist_info(wanted, root, sites)
        return (wanted.version, None, list_record(directory)) if directory else None
    directory, version = find_npm_package(wanted, root, node_modules)
    return (version, None, list_npm(directory)) if directory else None


def content_index(argv):
    parser = argparse.ArgumentParser(
        prog='runner.py content-index',
        description='List the files of the artifacts a scan report names, from the build caches, as the content_index '
                    'upload of the SecOps import API (v3). Nothing is written when no artifact was found.')
    parser.add_argument('--report', required=True, help='the scan report (JSON)')
    parser.add_argument('--output', required=True, help='the index file; gzipped when the name ends in .gz')
    parser.add_argument('--format', default='auto', choices=INDEX_FORMATS, help='the report format (default: detect)')
    parser.add_argument('--root', default='.', help='the checkout: report paths and node_modules are read from here')
    parser.add_argument('--m2-repository', help='the Maven repository (default: $SECOPS_M2_REPOSITORY, ~/.m2/repository)')
    parser.add_argument('--gradle-cache', help='the Gradle files-2.1 directory (default: $SECOPS_GRADLE_CACHE, '
                                               '$GRADLE_USER_HOME/caches/modules-2/files-2.1, ~/.gradle/...)')
    parser.add_argument('--site-packages', action='append', default=[],
                        help='a site-packages directory (repeatable; default: $SECOPS_SITE_PACKAGES, then a search)')
    parser.add_argument('--node-modules', action='append', default=[],
                        help='a node_modules directory (repeatable; default: <root>/node_modules)')
    args = parser.parse_args(argv)
    environ, root = os.environ, os.path.abspath(args.root)
    home = os.path.expanduser('~')
    m2 = args.m2_repository or environ.get('SECOPS_M2_REPOSITORY') or os.path.join(home, '.m2', 'repository')
    gradle = args.gradle_cache or environ.get('SECOPS_GRADLE_CACHE') or os.path.join(
        environ.get('GRADLE_USER_HOME') or os.path.join(home, '.gradle'), 'caches', 'modules-2', 'files-2.1')
    sites = args.site_packages or [d for d in environ.get('SECOPS_SITE_PACKAGES', '').split(os.pathsep) if d] \
        or discover_site_packages(root, environ)
    node_modules = args.node_modules or [os.path.join(root, 'node_modules')]
    try:
        packages = read_report_packages(args.report, args.format)
    except IndexReportError as exc:
        print(f'content-index: {exc}', file=sys.stderr)
        return 2
    report = build_content_index(packages, args.output, root=root, m2=m2, gradle=gradle, site_packages=sites,
                                 node_modules=node_modules)
    parts = ', '.join(f'{eco} {count}' for eco, count in sorted(report['by_ecosystem'].items())) or 'none'
    print(f'content-index: {report["listed"]} of {report["wanted"]} packages listed ({parts}); '
          f'{len(report["not_found"])} not found, {len(report["skipped"])} left out.', file=sys.stderr)
    for title, names in (('not found', report['not_found']), ('left out', report['skipped'])):
        if names:
            more = len(names) - INDEX_NAMED
            print(f'content-index: {title}: {"; ".join(names[:INDEX_NAMED])}' + (f"; and {more} more" if more > 0 else ''),
                  file=sys.stderr)
    if report['listed']:
        print(f'content-index: wrote {args.output}', file=sys.stderr)
    else:
        print('content-index: nothing found in the caches on this machine, so no file was written; the report is '
              'uploaded without an index and its package findings stay undecided.', file=sys.stderr)
    return 0



def scanner_data_update(argv):
    """K8S-1 A1: fill the scanner database volume from the intel feed, or roll a component back. The code is
    scanner_data_update.py next to this file (scan-runner/README.md, "scanner-data-update")."""
    return _load_scanner_data_update().main(argv)


def runner_agent_command(command, argv):
    """RUNNER-01 part 2.1: `register`, `run` and `reset-token`, the pull runner's commands (scan-runner/README.md,
    "The runner agent"). The package next to this file is imported only here, so the scan Job's commands above never
    load it. The agent gets this file's `redact` for the log lines it sends."""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    from runner_agent import cli
    return cli.main(command, argv, redact=redact)


def main():
    command = os.path.basename(sys.argv[0])
    argv = sys.argv[1:]
    if command == 'runner.py' and argv:
        command, argv = argv[0], argv[1:]
    if command in ('register', 'run', 'reset-token'):
        return runner_agent_command(command, argv)
    if command == 'checkout':
        return checkout(argv)
    if command == 'run-scanner':
        return run_scanner(argv)
    if command == 'upload-report':
        return upload_report(argv)
    if command == 'content-index':
        return content_index(argv)
    if command in ('depcheck-update', 'update-depcheck'):
        return depcheck_update(argv)
    if command == 'scanner-data-update':
        return scanner_data_update(argv)
    raise SystemExit('invoke as checkout, run-scanner, upload-report, content-index, depcheck-update, '
                     'scanner-data-update, register, run or reset-token')


if __name__ == '__main__':
    raise SystemExit(main())
