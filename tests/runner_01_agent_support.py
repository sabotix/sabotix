"""Support for the runner agent tests (RUNNER-01 part 2.1): the agent package loaded from scan-runner/ without
runner.py, a fake dashboard on 127.0.0.1, an injected clock, and a trivial in-memory executor (tests only).

The fake dashboard's thread is joined in `close()`; every test that starts one closes it in a fixture's teardown, so
no thread outlives its test (tests/conftest.py, LingeringThreadWarning).
"""
import importlib
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN_RUNNER = os.path.join(ROOT, 'scan-runner')

RUNNER_TOKEN = 'srt_' + 'R' * 12 + '_test_runner_token'
JOB_TOKEN = 'mscan_4812_' + 'J' * 24
CLONE_SECRET = 'clone-secret-' + 'C' * 20


def load_agent():
    """The runner_agent package and its modules, imported from scan-runner/ (runner.py is not imported)."""
    added = SCAN_RUNNER not in sys.path
    if added:
        sys.path.insert(0, SCAN_RUNNER)
    try:
        modules = {name: importlib.import_module(f'runner_agent.{name}')
                   for name in ('protocol', 'config', 'client', 'trace', 'loop', 'cli', 'executors.base',
                                'executors', 'datacache')}
    finally:
        if added:
            sys.path.remove(SCAN_RUNNER)
    return modules


AGENT = load_agent()
protocol = AGENT['protocol']
base = AGENT['executors.base']
datacache = AGENT['datacache']


def fill_cache(data_dir, components=None):
    """A complete live generation of each component under `data_dir`, made the way the refresher makes one (the updater's
    `promote` and `swap`), with files the size and shape the scanners' guards look for. For the tests that need a runner
    whose scanner data is already there."""
    sdu = datacache._updater()
    volume = sdu.Volume(str(data_dir))
    volume.check()
    for component in components or datacache.COMPONENTS:
        stage = volume.path('.stage', f'fill-{component}')
        os.makedirs(stage)
        if component in datacache.DATA_FILES:
            for name in datacache.DATA_FILES[component]:
                with open(os.path.join(stage, name), 'w') as out:
                    out.write(f'{component} {name}')
        elif component == 'osv':
            for ecosystem in datacache.OSV_ECOSYSTEMS:
                os.makedirs(os.path.join(stage, 'osv-scalibr', ecosystem))
                with open(os.path.join(stage, 'osv-scalibr', ecosystem, 'all.zip'), 'w') as out:
                    out.write(f'osv {ecosystem}')
        else:
            os.makedirs(os.path.join(stage, '6'))
            with open(os.path.join(stage, '6', 'vulnerability.db'), 'w') as out:
                out.write('grype')
        datacache._normalize(stage)
        generation = volume.promote(component, stage, 'fill', {'tool': 'test'})
        volume.swap(component, generation, 'fill')


class Response:
    def __init__(self, status, body=None, headers=None):
        self.status = status
        self.body = body
        self.headers = dict(headers or {})


class Recorded:
    def __init__(self, method, target, headers, body):
        self.method = method
        self.target = target
        parts = urlsplit(target)
        self.path = parts.path
        self.query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        self.headers = headers
        self.body = body

    def json(self):
        return json.loads(self.body.decode('utf-8'))

    def __repr__(self):
        return f'<{self.method} {self.target}>'


class FakeDashboard:
    """Answers the runner protocol from scripts. `queue(method, path, response)` answers the next call to that path;
    without a queued answer: verify 200, jobs/request 204, PUT 200, and the trace call behaves like the dashboard
    (offsets per job and stage, 202, 416 with Range and `range_mismatch`). Refusals carry the dashboard's JSON body
    (`{"error": <code>}`); `licence_locked` makes every call answer the licence gate's 403 (`licence_not_valid`),
    which the gate gives before any view, so before the token is looked at."""

    def __init__(self):
        self.requests = []
        self.scripts = {}
        self.job_status = protocol.JOB_STATUS_RUNNING
        self.forbid_job_calls = False
        self.licence_locked = False
        self.trace = {}
        self.trace_interval = 3
        self.verify_body = {'id': 7, 'name': 'compose-1', 'tag_list': [], 'run_untagged': True,
                            'contract_min': 1, 'contract_max': 2, 'feed_mode': False}
        self.lock = threading.Lock()
        dashboard = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _handle(self):
                length = int(self.headers.get('Content-Length') or 0)
                body = self.rfile.read(length) if length else b''
                recorded = Recorded(self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body)
                response = dashboard.answer(recorded)
                payload = response.body
                if isinstance(payload, (dict, list)):
                    payload = json.dumps(payload).encode('utf-8')
                payload = payload or b''
                self.send_response(response.status)
                for key, value in response.headers.items():
                    self.send_header(key, value)
                if payload:
                    self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                if payload:
                    self.wfile.write(payload)

            do_GET = do_POST = do_PUT = do_PATCH = _handle

        self.server = HTTPServer(('127.0.0.1', 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.05},
                                       name='runner-01-fake-dashboard', daemon=True)
        self.thread.start()

    @property
    def port(self):
        return self.server.server_address[1]

    @property
    def url(self):
        return f'http://127.0.0.1:{self.port}'

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def queue(self, method, path, response):
        with self.lock:
            self.scripts.setdefault((method, protocol.API_PREFIX + path), []).append(response)

    def calls(self, method=None, path=None):
        with self.lock:
            return [r for r in self.requests
                    if (method is None or r.method == method) and (path is None or r.path == protocol.API_PREFIX + path)]

    def job_headers(self):
        return {protocol.HEADER_JOB_STATUS: self.job_status,
                protocol.HEADER_TRACE_INTERVAL: str(self.trace_interval)}

    def answer(self, recorded):
        with self.lock:
            self.requests.append(recorded)
            queued = self.scripts.get((recorded.method, recorded.path))
            if queued:
                return queued.pop(0)
            if self.licence_locked:
                return licence_refusal()
        prefix = protocol.API_PREFIX
        if recorded.path == prefix + protocol.PATH_VERIFY:
            return Response(200, self.verify_body, {protocol.HEADER_FEED_MODE: '0'})
        if recorded.path == prefix + protocol.PATH_REQUEST_JOB:
            return Response(204, None, {protocol.HEADER_FEED_MODE: '0'})
        if recorded.method == 'PUT':
            if self.forbid_job_calls:
                return refusal(403, 'forbidden')
            return Response(200, {}, self.job_headers())
        if recorded.method == 'PATCH':
            if self.forbid_job_calls:
                return refusal(403, 'forbidden')
            return self._trace(recorded)
        return Response(404)

    def _trace(self, recorded):
        job_id = int(recorded.path.rstrip('/').split('/')[-2])
        key = (job_id, recorded.query.get(protocol.TRACE_STAGE_PARAM))
        first, _sep, last = recorded.headers.get('content-range', '').partition('-')
        start = int(first)
        with self.lock:
            held = self.trace.setdefault(key, bytearray())
            if start == len(held):
                held += recorded.body
                status = 202
            elif start + len(recorded.body) <= len(held):
                status = 202
            else:
                status = 416
            headers = {**self.job_headers(), protocol.HEADER_RANGE: f'0-{len(held)}'}
        return Response(status, {'error': 'range_mismatch'} if status == 416 else None, headers)

    def rewind_trace(self, job_id, stage, size):
        """The dashboard lost what it held past `size` bytes (the runner must resume from there)."""
        with self.lock:
            held = self.trace.setdefault((job_id, stage), bytearray())
            del held[size:]


class FakeTime:
    def __init__(self, start=1000.0):
        self.now = start
        self.sleeps = []

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class InMemoryExecutor(base.Executor):
    """A scripted executor: each `poll` takes the next item of `polls`. An item is a Status, or a callable that gets
    the sink (and the executor) and returns a Status or None (None means running). When the script is empty, `poll`
    returns `final` (running by default)."""

    name = 'in-process'

    def __init__(self, polls=(), final=None, refuse=None, start_error=None):
        self.polls = list(polls)
        self.final = final or base.Status.running()
        self.refuse = refuse
        self.start_error = start_error
        self.calls = []
        self.sink = None
        self.job = None

    def features(self):
        return {'scanners': {'Trivy': '0.0.0'}, 'tags_supported': [], 'scanner_data': 'none', 'volumes': [],
                'isolation': 'none'}

    def admit(self, job):
        self.calls.append('admit')
        if self.refuse:
            raise base.Refusal(self.refuse)

    def start(self, job, sink):
        self.calls.append('start')
        if self.start_error:
            raise self.start_error
        self.sink = sink
        self.job = job
        return {'job': job['id']}

    def poll(self, handle):
        self.calls.append('poll')
        if not self.polls:
            return self.final
        item = self.polls.pop(0)
        if callable(item):
            item = item(self.sink, self)
        return item or base.Status.running()

    def cancel(self, handle):
        self.calls.append('cancel')

    def cleanup(self, handle):
        self.calls.append('cleanup')

    def reap_orphans(self):
        self.calls.append('reap_orphans')


def refusal(status, code):
    """The dashboard's refusal of a runner call: its status and `{"error": <code>}` (routes/runner_api._error)."""
    return Response(status, {'error': code})


def licence_refusal():
    """The licence gate's answer to every machine call while the licence is locked (services/licence_gate)."""
    return Response(403, {'error': 'licence_not_valid', 'reason': 'expired',
                          'message': 'The licence of this installation is not valid.'})


#: The command of each step name the dashboard gives (services/scan_job_plan): the step vocabulary.
STEP_COMMANDS = {'checkout': 'checkout', 'uploader': 'upload-report'}


def job_answer(job_id=4812, contract=None, timeout=3540, steps=('checkout', 'scanner-trivy', 'uploader')):
    """A job answer of the shape services/scan_job_plan.build_plan gives (field by field; the contract test checks
    the real one against the runner)."""
    return {
        'id': job_id, 'token': JOB_TOKEN, 'attempt': 1,
        'contract': protocol.CONTRACT if contract is None else contract,
        'job_info': {'kind': 'repository', 'project_id': 31, 'environment_id': 77},
        'runner_info': {'timeout': timeout, 'trace_update_interval': 3, 'keepalive': 30},
        'steps': [{'name': name, 'command': STEP_COMMANDS.get(name, 'run-scanner'), 'image': 'runner', 'args': [],
                   'env': {}, 'working_dir': '/workspace', 'user': 65532, 'credentials': [], 'mounts': []}
                  for name in steps],
        'credentials': [{'name': 'clone', 'files': {'token': CLONE_SECRET}, 'path': '/var/run/secrets/secops-clone',
                         'mode': '0400'},
                        {'name': 'callback', 'files': {'token': JOB_TOKEN},
                         'path': '/var/run/secrets/secops-callback', 'mode': '0400'}],
        'volumes': [{'name': 'workspace', 'type': 'scratch', 'size_limit': '2Gi'},
                    {'name': 'tmp', 'type': 'scratch', 'size_limit': '2Gi'}],
        'files': [], 'images': {'zap': None, 'build': None},
    }


def runner_config(url, **overrides):
    config = AGENT['config']
    values = dict(url=url, token=RUNNER_TOKEN, executor='in-process', name='compose-1', check_interval=3,
                  allow_insecure_url=True, source='file')
    values.update(overrides)
    return config.RunnerConfig(**values)


def make_client(url):
    return AGENT['client'].RunnerClient(url, timeout=5, version='test', use_env_proxy=False)


def make_agent(dashboard, executor, fake_time, **overrides):
    loop = AGENT['loop']
    cfg = overrides.pop('cfg', None) or runner_config(dashboard.url)
    return loop.Agent(cfg, make_client(dashboard.url), executor, system_id='s_test', version='test',
                      clock=fake_time.clock, sleep=fake_time.sleep, random=overrides.pop('random', lambda: 0.0),
                      **overrides)
