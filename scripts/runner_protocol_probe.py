#!/usr/bin/env python3
"""A fake scan runner: walks the runner protocol once against a dashboard, for acceptance runs and for people who write
their own runner. Standard library only; it is one file and runs from anywhere (it imports nothing from the dashboard).

    python3 runner_protocol_probe.py --url https://dashboard.example --token-file runner.token \\
        --scanner Trivy --report trivy-report.json

What it does, one line per step:

    verify ok                      the runner token is accepted (`--dry-run` stops here)
    job 123 attempt 1              asks for one job and takes the lease
    ack ok                         first state report (`running`) acknowledges the lease
    trace 0-63 ok                  three 64-byte pieces of one step's log, then the second piece again, which the
    trace 64-127 repeat ok         dashboard must take as a repeat and not store twice
    stages ok                      stage states of the steps that "ran"
    upload ok                      the ready report `--report`, for the scanner `--scanner`, through the job's callback
    done                           final state `success`

The runner token is read from `--token-file` and never from an argument or the environment. Neither it nor the job token
is ever printed: every line goes through a filter that replaces both. TLS is always verified (`--ca-file` adds a
certificate authority); there is no switch to turn that off, and an address with plain `http` is accepted only for
localhost. The probe follows no redirect, since a redirect would carry a token to another address.

The wire names below (paths, headers, fields, states) are a copy of the dashboard's `services/runner_protocol.py`,
listed in `WIRE`; `tests/test_runner_01_probe.py` compares each with the dashboard's module, so the copy cannot drift.
The report upload is the scan callback, not part of the protocol (`docs/runner-protocol.md`); its path and form fields
are the probe's own (`PROBE_ONLY`).

Exit codes: 0 done; 1 the dashboard refused a call (the status and the error word of its answer are printed), or did
not answer as the protocol says, or could not be reached; 2 usage; 3 no job available.
"""
import argparse
import hashlib
import json
import os
import platform
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

# -- the wire names (a copy of services/runner_protocol.py; the test compares them one by one) ---------------------------

CONTRACT = 2
API_PREFIX = '/api/runner/v1'
PATH_VERIFY = '/runners/verify'
PATH_REQUEST_JOB = '/jobs/request'
PATH_JOB = '/jobs/{job_id}'
PATH_TRACE = '/jobs/{job_id}/trace'
TRACE_STAGE_PARAM = 'stage'
METHOD_VERIFY = 'POST'
METHOD_REQUEST_JOB = 'POST'
METHOD_UPDATE_JOB = 'PUT'
METHOD_TRACE = 'PATCH'
STATUS_OK = 200
STATUS_JOB = 201
STATUS_ACCEPTED = 202
STATUS_NO_JOB = 204
STATUS_RANGE_MISMATCH = 416
HEADER_JOB_TOKEN = 'JOB-TOKEN'
HEADER_CONTENT_RANGE = 'Content-Range'
HEADER_RANGE = 'Range'
HEADER_JOB_STATUS = 'Job-Status'
JOB_STATUS_CANCELING = 'canceling'
FIELD_TOKEN = 'token'
FIELD_SYSTEM_ID = 'system_id'
FIELD_INFO = 'info'
FIELD_STATE = 'state'
FIELD_STAGES = 'stages'
FIELD_FAILURE_REASON = 'failure_reason'
FIELD_ERROR = 'error'
INFO_NAME = 'name'
INFO_VERSION = 'version'
INFO_PLATFORM = 'platform'
INFO_ARCHITECTURE = 'architecture'
INFO_EXECUTOR = 'executor'
INFO_CONTRACT = 'contract'
INFO_FEATURES = 'features'
EXECUTOR_IN_PROCESS = 'in-process'
FEATURE_SCANNERS = 'scanners'
FEATURE_TAGS_SUPPORTED = 'tags_supported'
FEATURE_SCANNER_DATA = 'scanner_data'
FEATURE_VOLUMES = 'volumes'
FEATURE_ISOLATION = 'isolation'
SCANNER_DATA_NONE = 'none'
ISOLATION_NONE = 'none'
STATE_RUNNING = 'running'
STATE_SUCCESS = 'success'
STATE_FAILED = 'failed'
STATE_CANCELLED = 'cancelled'
REASON_RUNNER_REFUSED = 'runner_refused'
STAGE_KEYS = ('started_at', 'finished_at', 'exit_code', 'reason')
VERIFY_ID = 'id'
VERIFY_CONTRACT_MIN = 'contract_min'
VERIFY_CONTRACT_MAX = 'contract_max'
JOB_ID = 'id'
JOB_TOKEN = 'token'
JOB_ATTEMPT = 'attempt'
JOB_CONTRACT = 'contract'
JOB_STEPS = 'steps'
STEP_NAME = 'name'
STEP_COMMAND = 'command'
STEP_ARGS = 'args'
COMMAND_UPLOAD_REPORT = 'upload-report'

#: Every name above, for the test that holds the copy equal to `services/runner_protocol.py`.
WIRE = ('CONTRACT', 'API_PREFIX', 'PATH_VERIFY', 'PATH_REQUEST_JOB', 'PATH_JOB', 'PATH_TRACE', 'TRACE_STAGE_PARAM',
        'METHOD_VERIFY', 'METHOD_REQUEST_JOB', 'METHOD_UPDATE_JOB', 'METHOD_TRACE', 'STATUS_OK', 'STATUS_JOB',
        'STATUS_ACCEPTED', 'STATUS_NO_JOB', 'STATUS_RANGE_MISMATCH', 'HEADER_JOB_TOKEN', 'HEADER_CONTENT_RANGE',
        'HEADER_RANGE', 'HEADER_JOB_STATUS', 'JOB_STATUS_CANCELING', 'FIELD_TOKEN', 'FIELD_SYSTEM_ID', 'FIELD_INFO',
        'FIELD_STATE', 'FIELD_STAGES', 'FIELD_FAILURE_REASON', 'FIELD_ERROR', 'INFO_NAME', 'INFO_VERSION', 'INFO_PLATFORM',
        'INFO_ARCHITECTURE', 'INFO_EXECUTOR', 'INFO_CONTRACT', 'INFO_FEATURES', 'EXECUTOR_IN_PROCESS',
        'FEATURE_SCANNERS', 'FEATURE_TAGS_SUPPORTED', 'FEATURE_SCANNER_DATA', 'FEATURE_VOLUMES', 'FEATURE_ISOLATION',
        'SCANNER_DATA_NONE', 'ISOLATION_NONE', 'STATE_RUNNING', 'STATE_SUCCESS', 'STATE_FAILED', 'STATE_CANCELLED',
        'REASON_RUNNER_REFUSED', 'STAGE_KEYS', 'VERIFY_ID', 'VERIFY_CONTRACT_MIN', 'VERIFY_CONTRACT_MAX', 'JOB_ID',
        'JOB_TOKEN', 'JOB_ATTEMPT', 'JOB_CONTRACT', 'JOB_STEPS', 'STEP_NAME', 'STEP_COMMAND', 'STEP_ARGS',
        'COMMAND_UPLOAD_REPORT')

# -- the probe's own names (not in the protocol) --------------------------------------------------------------------------

PROBE_VERSION = '1'
CONTENT_TYPE_JSON = 'application/json'
CONTENT_TYPE_TRACE = 'text/plain; charset=utf-8'
#: The scan callback of one report (`routes/manual_scans.py`): not part of the protocol. The job token is the Bearer.
UPLOAD_PATH = '/api/manual-scans/{job_id}/tasks/{task_id}/reports'
#: The report kind the dashboard expects first for each scanner (`manual_scan_service.REPORT_KINDS_BY_SCANNER`). The
#: probe uploads that one report; a scanner whose task needs more files (Dependency-Check, ZAP) is not for this probe.
SCANNER_REPORT_KINDS = {
    'Trivy': 'trivy_report', 'Trivy Image': 'trivy_image_report', 'Semgrep': 'semgrep_report',
    'OSV-Scanner': 'osv_report', 'Syft': 'sbom', 'Gitleaks': 'gitleaks_report', 'Grype': 'grype_report',
}
SYSTEM_ID_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$')
ERROR_WORD_PATTERN = re.compile(r'^[a-z][a-z0-9_]{0,39}$')
PIECE_BYTES = 64
PIECES = 3
DEFAULT_TIMEOUT = 30
EXIT_DONE, EXIT_REFUSED, EXIT_USAGE, EXIT_NO_JOB = 0, 1, 2, 3
PROBE_ONLY = ('PROBE_VERSION', 'CONTENT_TYPE_JSON', 'CONTENT_TYPE_TRACE', 'UPLOAD_PATH',
              'SCANNER_REPORT_KINDS', 'SYSTEM_ID_PATTERN', 'ERROR_WORD_PATTERN', 'PIECE_BYTES', 'PIECES',
              'DEFAULT_TIMEOUT', 'EXIT_DONE', 'EXIT_REFUSED', 'EXIT_USAGE', 'EXIT_NO_JOB', 'WIRE', 'PROBE_ONLY')


class Stop(Exception):
    """Ends the run with an exit code (the reason has already been printed)."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry a token to another address: it is an answer like any other, never followed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


class Probe:

    def __init__(self, url, runner_token, *, timeout, opener, out, system_id, scanner):
        self.base = url.rstrip('/') + API_PREFIX
        self.root = url.rstrip('/')
        self.runner_token = runner_token
        self.job_token = None
        self.timeout = timeout
        self.opener = opener
        self.out = out
        self.system_id = system_id
        self.scanner = scanner

    # -- output: the one place anything is printed, and it never prints a token -------------------------------------

    def say(self, text):
        for secret in (self.runner_token, self.job_token):
            if secret:
                text = text.replace(secret, '***')
        print(text, file=self.out)
        try:
            self.out.flush()
        except (AttributeError, ValueError):
            pass

    # -- one HTTP call ----------------------------------------------------------------------------------------------

    def call(self, method, url, *, body=None, headers=None):
        """`(status, headers, data)`. A 4xx or 5xx is an answer, not an exception; an unreachable dashboard is exit 1."""
        request = urllib.request.Request(url, data=body, method=method, headers=dict(headers or {}))
        request.add_header('Accept', CONTENT_TYPE_JSON)
        request.add_header('User-Agent', f'runner-protocol-probe/{PROBE_VERSION}')
        try:
            response = self.opener.open(request, timeout=self.timeout)
        except urllib.error.HTTPError as error:
            return error.code, error.headers, error.read()
        except (urllib.error.URLError, OSError) as error:
            reason = getattr(error, 'reason', error)
            self.say(f'cannot reach the dashboard: {type(reason).__name__}')
            raise Stop(EXIT_REFUSED) from None
        try:
            status = getattr(response, 'status', None) or response.getcode()
            return status, response.headers, response.read()
        finally:
            response.close()

    def json_call(self, method, path, payload, extra=None):
        headers = {'Content-Type': CONTENT_TYPE_JSON}
        headers.update(extra or {})
        return self.call(method, self.base + path, body=json.dumps(payload, separators=(',', ':')).encode('utf-8'),
                         headers=headers)

    def refused(self, step, status, data):
        """Print what the dashboard refused: its status and the error word of the body (nothing else of the body)."""
        word = 'no error word'
        try:
            found = json.loads(data or b'null')
            if isinstance(found, dict) and isinstance(found.get(FIELD_ERROR), str) \
                    and ERROR_WORD_PATTERN.match(found[FIELD_ERROR]):
                word = found[FIELD_ERROR]
        except ValueError:
            pass
        self.say(f'{step} refused: status {status}, {word}')
        raise Stop(EXIT_REFUSED)

    def expect(self, step, answer, *wanted):
        status, headers, data = answer
        if status not in wanted:
            self.refused(step, status, data)
        return status, headers, data

    def parsed(self, step, data):
        try:
            found = json.loads(data or b'null')
        except ValueError:
            found = None
        if not isinstance(found, dict):
            self.say(f'{step} refused: the answer is not a JSON object')
            raise Stop(EXIT_REFUSED)
        return found

    # -- the steps ------------------------------------------------------------------------------------------------

    def info(self):
        scanners = {self.scanner: PROBE_VERSION} if self.scanner else {}
        return {INFO_NAME: 'protocol-probe', INFO_VERSION: PROBE_VERSION, INFO_PLATFORM: platform.system().lower(),
                INFO_ARCHITECTURE: platform.machine(), INFO_EXECUTOR: EXECUTOR_IN_PROCESS, INFO_CONTRACT: CONTRACT,
                INFO_FEATURES: {FEATURE_SCANNERS: scanners, FEATURE_TAGS_SUPPORTED: [],
                                FEATURE_SCANNER_DATA: SCANNER_DATA_NONE, FEATURE_VOLUMES: [],
                                FEATURE_ISOLATION: ISOLATION_NONE}}

    def identity(self):
        return {FIELD_TOKEN: self.runner_token, FIELD_SYSTEM_ID: self.system_id, FIELD_INFO: self.info()}

    def verify(self):
        _s, _h, data = self.expect('verify', self.json_call(METHOD_VERIFY, PATH_VERIFY, self.identity()), STATUS_OK)
        answer = self.parsed('verify', data)
        low, high = answer.get(VERIFY_CONTRACT_MIN), answer.get(VERIFY_CONTRACT_MAX)
        if isinstance(low, int) and isinstance(high, int) and not low <= CONTRACT <= high:
            self.say(f'verify refused: the dashboard serves contracts {low} to {high}, this probe speaks {CONTRACT}')
            raise Stop(EXIT_REFUSED)
        self.say(f'verify ok (runner {answer.get(VERIFY_ID)}, contracts {low} to {high})')

    def request_job(self):
        status, _h, data = self.expect('job request',
                                       self.json_call(METHOD_REQUEST_JOB, PATH_REQUEST_JOB, self.identity()),
                                       STATUS_JOB, STATUS_NO_JOB)
        if status == STATUS_NO_JOB:
            self.say('no job available')
            raise Stop(EXIT_NO_JOB)
        job = self.parsed('job request', data)
        token = job.get(JOB_TOKEN)
        if not isinstance(token, str) or not token:
            self.say('job request refused: the answer holds no job token')
            raise Stop(EXIT_REFUSED)
        self.job_token = token                                  # from here on every line is filtered for it too
        if job.get(JOB_CONTRACT) != CONTRACT:
            self.say(f'job {job.get(JOB_ID)} refused by the probe: it is written in contract {job.get(JOB_CONTRACT)}')
            raise Stop(EXIT_REFUSED)
        self.say(f'job {job.get(JOB_ID)} attempt {job.get(JOB_ATTEMPT)}')
        return job

    def report_state(self, job_id, state, *, stages=None, failure_reason=None):
        payload = {FIELD_TOKEN: self.job_token, FIELD_STATE: state}
        if failure_reason:
            payload[FIELD_FAILURE_REASON] = failure_reason
        if stages:
            payload[FIELD_STAGES] = stages
        answer = self.expect(f'state {state}',
                             self.json_call(METHOD_UPDATE_JOB, PATH_JOB.format(job_id=job_id), payload), STATUS_OK)
        self.check_cancel(job_id, answer[1], state)

    def check_cancel(self, job_id, headers, sent_state=None):
        if headers is not None and headers.get(HEADER_JOB_STATUS) == JOB_STATUS_CANCELING \
                and sent_state != STATE_CANCELLED:
            self.say(f'job {job_id} is being cancelled by the dashboard')
            self.report_state(job_id, STATE_CANCELLED)
            raise Stop(EXIT_REFUSED)

    def trace_piece(self, job_id, stage, first, data):
        last = first + len(data) - 1
        headers = {HEADER_JOB_TOKEN: self.job_token, HEADER_CONTENT_RANGE: f'{first}-{last}',
                   'Content-Type': CONTENT_TYPE_TRACE}
        query = urllib.parse.urlencode({TRACE_STAGE_PARAM: stage})
        status, answer_headers, body = self.call(
            METHOD_TRACE, f'{self.base}{PATH_TRACE.format(job_id=job_id)}?{query}', body=data, headers=headers)
        if status == STATUS_RANGE_MISMATCH:
            self.say(f'trace {first}-{last} refused: status {status}, range_mismatch '
                     f'(the dashboard holds {answer_headers.get(HEADER_RANGE)})')
            raise Stop(EXIT_REFUSED)
        if status != STATUS_ACCEPTED:
            self.refused(f'trace {first}-{last}', status, body)
        self.check_cancel(job_id, answer_headers)
        return answer_headers.get(HEADER_RANGE)

    def send_trace(self, job_id, stage):
        """Three 64-byte pieces of one step's log with the `Content-Range` of each; then the second again, which the
        dashboard must answer 202 without moving its offset (a repeat)."""
        lines = [f'probe trace line {index:02d} '.ljust(PIECE_BYTES - 1, '.') + '\n'
                 for index in range(PIECES)]
        pieces = [line.encode('ascii') for line in lines]
        offset = 0
        for piece in pieces:
            held = self.trace_piece(job_id, stage, offset, piece)
            self.expect_held(offset, piece, held, offset + len(piece))
            self.say(f'trace {offset}-{offset + len(piece) - 1} ok')
            offset += len(piece)
        first = PIECE_BYTES
        held = self.trace_piece(job_id, stage, first, pieces[1])
        self.expect_held(first, pieces[1], held, offset, repeat=True)
        self.say(f'trace {first}-{first + len(pieces[1]) - 1} repeat ok')

    def expect_held(self, first, piece, held, expected, repeat=False):
        if held != f'0-{expected}':
            what = 'repeat' if repeat else 'piece'
            self.say(f'trace {first}-{first + len(piece) - 1} refused: after this {what} the dashboard should hold '
                     f'{expected} bytes, it says {held}')
            raise Stop(EXIT_REFUSED)

    def upload(self, job, report_path):
        kind = SCANNER_REPORT_KINDS[self.scanner]
        job_id, attempt = job[JOB_ID], job[JOB_ATTEMPT]
        spec = None
        for step in job.get(JOB_STEPS) or []:
            if step.get(STEP_COMMAND) != COMMAND_UPLOAD_REPORT:
                continue
            args = step.get(STEP_ARGS) or []
            for index, arg in enumerate(args[:-1]):
                if arg == '--report':
                    fields = str(args[index + 1]).split(':', 5)
                    if len(fields) == 6 and fields[2] == kind:
                        spec = fields
        if spec is None:
            self.say(f'upload: the job has no {kind} report to send for {self.scanner}')
            self.report_state(job_id, STATE_FAILED, failure_reason=REASON_RUNNER_REFUSED)
            raise Stop(EXIT_REFUSED)
        task_id, spec_attempt = spec[0], spec[1]
        with open(report_path, 'rb') as handle:
            payload = handle.read()
        filename = os.path.basename(spec[3]) or os.path.basename(report_path)
        form = {'attempt': spec_attempt or attempt, 'report_kind': kind, 'filename': filename, 'exit_code': '0',
                'scanner_version': PROBE_VERSION, 'ruleset_version': '', 'db_version': '', 'scanner_error': '',
                'checksum_sha256': hashlib.sha256(payload).hexdigest()}
        boundary = ('----probe-' + uuid.uuid4().hex).encode()
        parts = []
        for key, value in form.items():
            parts += [b'--' + boundary, f'Content-Disposition: form-data; name="{key}"'.encode(), b'',
                      str(value).encode()]
        parts += [b'--' + boundary, f'Content-Disposition: form-data; name="file"; filename="{filename}"'.encode(),
                  b'Content-Type: application/octet-stream', b'', payload, b'--' + boundary + b'--', b'']
        url = self.root + UPLOAD_PATH.format(job_id=job_id, task_id=task_id)
        status, _h, data = self.call('POST', url, body=b'\r\n'.join(parts), headers={
            'Authorization': f'Bearer {self.job_token}',
            'Content-Type': f'multipart/form-data; boundary={boundary.decode()}'})
        if status >= 300:
            self.refused('upload', status, data)
        self.say(f'upload ok ({kind}, {len(payload)} bytes)')

    # -- the whole walk -------------------------------------------------------------------------------------------

    def run(self, report_path, dry_run):
        self.verify()
        if dry_run:
            return
        job = self.request_job()
        job_id = job[JOB_ID]
        steps = [step[STEP_NAME] for step in job.get(JOB_STEPS) or [] if isinstance(step.get(STEP_NAME), str)]
        if not steps:
            self.say(f'job {job_id} has no steps')
            raise Stop(EXIT_REFUSED)
        self.report_state(job_id, STATE_RUNNING)
        self.say('ack ok')
        self.send_trace(job_id, steps[0])
        upload_steps = {step[STEP_NAME] for step in job.get(JOB_STEPS) or []
                        if step.get(STEP_COMMAND) == COMMAND_UPLOAD_REPORT}
        stages = {name: {'started_at': _now(), 'finished_at': _now(), 'exit_code': 0}
                  for name in steps if name not in upload_steps}
        stages.update({name: {'started_at': _now()} for name in upload_steps})
        self.report_state(job_id, STATE_RUNNING, stages=stages)
        self.say('stages ok')
        self.upload(job, report_path)
        stages.update({name: {'started_at': stages[name]['started_at'], 'finished_at': _now(), 'exit_code': 0}
                       for name in upload_steps})
        self.report_state(job_id, STATE_SUCCESS, stages=stages)
        self.say(f'done: job {job_id} reported {STATE_SUCCESS}')


class _Usage(Exception):
    pass


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise _Usage(message)


def _parser():
    parser = _ArgumentParser(
        allow_abbrev=False, description='A fake scan runner: verifies a runner token, takes one job, traces it, uploads a ready report '
                    'and reports success. The tokens are never printed.',
        epilog='Exit codes: 0 done; 1 refused by the dashboard (status and error word printed); 2 usage; '
               '3 no job available.')
    parser.add_argument('--url', required=True, help='the dashboard address, for example https://dashboard.example')
    parser.add_argument('--token-file', required=True, help='a file holding the runner token (srt_...)')
    parser.add_argument('--scanner', help='the scanner the report is from: ' + ', '.join(sorted(SCANNER_REPORT_KINDS)))
    parser.add_argument('--report', help='the ready scan report to upload (a Trivy JSON file, for example)')
    parser.add_argument('--dry-run', action='store_true', help='verify the token and stop; asks for no job')
    parser.add_argument('--timeout', type=float, default=DEFAULT_TIMEOUT, help='seconds for one call (default 30)')
    parser.add_argument('--ca-file', help='a PEM file of certificate authorities to trust in addition to the system\'s')
    parser.add_argument('--system-id', help='this probe\'s system id (default: a random probe-<hex>)')
    return parser


def _usage(out, message):
    print(f'usage error: {message}', file=out)
    return EXIT_USAGE


def _read_token(path):
    with open(path, encoding='utf-8') as handle:
        token = handle.read().strip()
    if not token or any(ch.isspace() for ch in token):
        raise ValueError('empty or not a single token')
    return token


def _check_url(url):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        raise ValueError('--url must be an http or https address')
    if parts.scheme == 'http' and parts.hostname not in ('localhost', '127.0.0.1', '::1'):
        raise ValueError('a plain http address is accepted for localhost only; use https')
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError('--url must be the address alone')


def _default_opener(ca_file):
    context = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _NoRedirect())


def main(argv=None, *, opener=None, out=None):
    """Runs the probe and returns the exit code. `opener` (an object with `open(request, timeout=)`) is for tests, which
    point it at the application's test client; the real run builds one that verifies TLS and follows no redirect."""
    out = out or sys.stdout
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except _Usage as error:
        return _usage(out, str(error))
    except SystemExit as stop:                       # --help
        return EXIT_DONE if not stop.code else EXIT_USAGE
    try:
        _check_url(args.url)
        if not args.dry_run:
            if args.scanner not in SCANNER_REPORT_KINDS:
                raise ValueError('--scanner is required and is one of: ' + ', '.join(sorted(SCANNER_REPORT_KINDS)))
            if not args.report or not os.path.isfile(args.report):
                raise ValueError('--report must name a readable file')
        if args.system_id is not None and not SYSTEM_ID_PATTERN.match(args.system_id):
            raise ValueError('--system-id does not match ' + SYSTEM_ID_PATTERN.pattern)
        if args.timeout <= 0:
            raise ValueError('--timeout must be positive')
        if args.ca_file and not os.path.isfile(args.ca_file):
            raise ValueError('--ca-file must name a readable file')
    except ValueError as error:
        return _usage(out, str(error))
    try:
        token = _read_token(args.token_file)
    except (OSError, ValueError):
        return _usage(out, '--token-file must be a readable file holding one token')
    try:
        built = opener or _default_opener(args.ca_file)
    except (OSError, ssl.SSLError):
        return _usage(out, '--ca-file could not be read as certificate authorities')
    probe = Probe(args.url, token, timeout=args.timeout, opener=built, out=out,
                  system_id=args.system_id or 'probe-' + uuid.uuid4().hex[:12], scanner=args.scanner)
    try:
        probe.run(args.report, args.dry_run)
    except Stop as stop:
        return stop.code
    return EXIT_DONE


if __name__ == '__main__':
    sys.exit(main())
