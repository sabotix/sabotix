"""Support for the Kubernetes executor tests (RUNNER-01 part 4.2b): the executor package loaded from scan-runner/, an
in-memory Kubernetes API (`FakeCluster`), and the runner configuration that matches a job answer of the dashboard.

No thread, no network, no sleep: the executor's API calls go to `FakeCluster.request` (the transport seam), and its
clock and sleep are a `FakeTime` (tests/runner_01_agent_support.py).
"""
import base64
import copy
import importlib
import json
from urllib.parse import parse_qs

from tests.runner_01_agent_support import AGENT, FakeTime  # noqa: F401  (loads runner_agent from scan-runner/)

kubernetes = importlib.import_module('runner_agent.executors.kubernetes')
executor_module = importlib.import_module('runner_agent.executors.kubernetes.executor')
admission = importlib.import_module('runner_agent.executors.kubernetes.admission')
cluster_module = importlib.import_module('runner_agent.executors.kubernetes.cluster')
api_module = importlib.import_module('runner_agent.executors.kubernetes.api')
lease_module = importlib.import_module('runner_agent.executors.kubernetes.lease')
runner_render = importlib.import_module('runner_agent.executors.kubernetes.render')
protocol = AGENT['protocol']
base = AGENT['executors.base']

RUNNER_ID = 7
NAMESPACE = 'scan-runner'
PINNED_IMAGE = 'registry.example/scan-runner@sha256:' + 'b' * 64


def _selector_matches(selector, labels):
    for term in (selector or '').split(','):
        if not term:
            continue
        key, _sep, value = term.partition('=')
        if (labels or {}).get(key) != value:
            return False
    return True


class FakeCluster:
    """An in-memory Kubernetes API for one namespace: Jobs, pods (with their logs), Secrets and ConfigMaps, with the
    status codes the API server answers. `fail[(method, kind)] = status` makes such calls fail; `linger` keeps a
    deleted Job readable (with `deletionTimestamp`) for that many reads, as a Foreground deletion does while its pods
    stop; `never_gone` keeps it for ever. Leases (the runner lock, part 4.4a) carry a resourceVersion: a create sets it,
    a replace that names another one answers 409, as the API server does."""

    def __init__(self, namespace=NAMESPACE):
        self.namespace = namespace
        self.objects = {'jobs': {}, 'pods': {}, 'secrets': {}, 'configmaps': {}, 'cronjobs': {}, 'leases': {}}
        self._version = 100
        self.logs = {}
        self.calls = []
        self.fail = {}
        self.linger = 0
        self.never_gone = False
        self._lingering = {}

    # -- the transport seam ---------------------------------------------------------------------------------------------

    def request(self, method, path, body=None):
        self.calls.append((method, path))
        base_path, _sep, query = path.partition('?')
        params = {key: values[0] for key, values in parse_qs(query).items()}
        parts = [part for part in base_path.split('/') if part]
        index = parts.index('namespaces')
        assert parts[index + 1] == self.namespace, f'a call outside the namespace: {path}'
        rest = parts[index + 2:]
        kind = rest[0]
        name = rest[1] if len(rest) > 1 else None
        if (method, kind) in self.fail:
            return self.fail[(method, kind)], {'kind': 'Status', 'reason': 'InternalError',
                                               'message': 'made-up failure with details'}
        store = self.objects[kind]
        if len(rest) > 2 and rest[2] == 'log':
            return self._log(name, params)
        if method == 'POST':
            name = body['metadata']['name']
            if name in store:
                return 409, {'kind': 'Status', 'reason': 'AlreadyExists'}
            stored = copy.deepcopy(body)
            if kind == 'jobs':
                stored['status'] = {'active': 1}
            if kind == 'leases':
                self._stamp(stored)
            store[name] = stored
            return 201, copy.deepcopy(stored)
        if method == 'PUT':
            if name not in store:
                return 404, {'reason': 'NotFound'}
            if kind == 'leases':
                if (body.get('metadata') or {}).get('resourceVersion') != store[name]['metadata']['resourceVersion']:
                    return 409, {'kind': 'Status', 'reason': 'Conflict'}
                stored = copy.deepcopy(body)
                self._stamp(stored)
                store[name] = stored
                return 200, copy.deepcopy(stored)
            store[name] = copy.deepcopy(body)
            return 200, copy.deepcopy(body)
        if method == 'GET' and name is None:
            items = [copy.deepcopy(item) for item in store.values()
                     if _selector_matches(params.get('labelSelector'), (item.get('metadata') or {}).get('labels'))]
            return 200, {'items': items}
        if method == 'GET':
            if name not in store:
                return 404, {'reason': 'NotFound'}
            if kind == 'jobs' and name in self._lingering:
                if not self.never_gone:
                    self._lingering[name] -= 1
                    if self._lingering[name] < 0:
                        del self._lingering[name]
                        del store[name]
                        return 404, {'reason': 'NotFound'}
            return 200, copy.deepcopy(store[name])
        if method == 'DELETE' and name is None:
            for key in [key for key, item in store.items()
                        if _selector_matches(params.get('labelSelector'), (item.get('metadata') or {}).get('labels'))]:
                del store[key]
            return 200, {'kind': 'Status', 'status': 'Success'}
        if method == 'DELETE':
            if name not in store:
                return 404, {'reason': 'NotFound'}
            if kind == 'jobs' and (self.linger or self.never_gone):
                store[name].setdefault('metadata', {})['deletionTimestamp'] = '2026-12-20T10:10:00Z'
                self._lingering.setdefault(name, self.linger)
                return 200, copy.deepcopy(store[name])
            del store[name]
            return 200, {'kind': 'Status', 'status': 'Success'}
        raise AssertionError(f'unhandled call {method} {path}')

    def _log(self, pod, params):
        if pod not in self.objects['pods']:
            return 404, {'reason': 'NotFound'}
        lines = self.logs.get((pod, params['container']))
        if lines is None:
            return 400, {'reason': 'BadRequest'}
        assert params.get('timestamps') == 'true'
        since = params.get('sinceTime')
        if since:
            second = since.rstrip('Z')
            lines = [line for line in lines if line[:19] >= second]
        data = ''.join(line + '\n' for line in lines).encode('utf-8')[:int(params['limitBytes'])]
        return 200, {'raw': data.decode('utf-8', errors='replace')}

    def _stamp(self, stored):
        self._version += 1
        stored.setdefault('metadata', {})['resourceVersion'] = str(self._version)

    # -- helpers the tests drive the cluster with -----------------------------------------------------------------------

    def lease(self, runner_id=RUNNER_ID):
        return self.objects['leases'].get(lease_module.lease_name(runner_id))

    def write_lease(self, runner_id=RUNNER_ID, **spec):
        """Change the runner's Lease as another writer would (a new resourceVersion)."""
        stored = self.objects['leases'][lease_module.lease_name(runner_id)]
        stored['spec'].update(spec)
        self._stamp(stored)

    def secret_data(self, name):
        return {key: base64.b64decode(value).decode() for key, value in
                (self.objects['secrets'][name].get('data') or {}).items()}

    def add_pod(self, job_name, labels, init=(), main=(), created='2026-12-20T10:00:00Z'):
        """A pod of the Job: `init` and `main` are container statuses (`{name, state, imageID?}`)."""
        name = f'{job_name}-pod'
        self.objects['pods'][name] = {'metadata': {'name': name, 'labels': dict(labels), 'creationTimestamp': created},
                                      'status': {'initContainerStatuses': [dict(c) for c in init],
                                                 'containerStatuses': [dict(c) for c in main]}}
        return name

    def set_statuses(self, pod, init=(), main=()):
        self.objects['pods'][pod]['status'] = {'initContainerStatuses': [dict(c) for c in init],
                                               'containerStatuses': [dict(c) for c in main]}

    def complete(self, job_name):
        self.objects['jobs'][job_name]['status'] = {'completionTime': '2026-12-20T10:05:00Z', 'conditions': [
            {'type': 'Complete', 'status': 'True'}]}

    def fail_job(self, job_name, reason='BackoffLimitExceeded'):
        self.objects['jobs'][job_name]['status'] = {'conditions': [
            {'type': 'Failed', 'status': 'True', 'reason': reason}]}

    def calls_to(self, method, kind):
        return [path for m, path in self.calls if m == method and f'/{kind}' in path]


def terminated(name, code=0, reason='Completed', image='registry.example/scan-runner@sha256:' + 'c' * 64):
    return {'name': name, 'imageID': image,
            'state': {'terminated': {'exitCode': code, 'reason': reason, 'startedAt': '2026-12-20T10:00:01Z',
                                     'finishedAt': '2026-12-20T10:00:09Z'}}}


def running(name):
    return {'name': name, 'state': {'running': {'startedAt': '2026-12-20T10:00:10Z'}}}


def waiting(name, reason='PodInitializing'):
    return {'name': name, 'state': {'waiting': {'reason': reason}}}


def options_for(answer, runner):
    """The `[runners.kubernetes]` settings of a runner configured with the values the direct path renders with
    (`runner`: the direct path's cluster value without the attempt's names) and with the volumes the answer names."""
    options = {'namespace': runner['namespace'], 'service_account': runner['service_account'],
               'image': runner['runner_image'], 'callback_url': runner['callback_base_url'],
               'workspace_size_limit': runner['workspace_size_limit'], 'tmp_size_limit': runner['tmp_size_limit']}
    for volume in (answer.get(protocol.JOB_POD) or {}).get(protocol.POD_VOLUMES) or []:
        if volume.get('type') != 'provided':
            continue
        source = volume['source']
        if volume['name'] == 'scanner-db':
            options['scanner_db_volume'] = f'pvc/{source["name"]}'
        elif volume['name'] == 'semgrep-rules':
            options['semgrep_rules_volume'] = f'{source["kind"]}/{source["name"]}'
        elif volume['name'] == 'feed-registry':
            options['feed_credential_secret'] = source['name']
    return options


def environ_for(runner):
    """The runner's own environment: the proxy variables the direct path passed to the checkout step."""
    return {entry['name']: entry['value'] for entry in runner['proxy_env']}


def make_executor(fake, options, *, runner_id=RUNNER_ID, environ=None, fake_time=None, url='https://dash.example',
                  lock=True):
    """The executor, bound to `runner_id`. With `lock` (and an id) it holds the runner lock, as the agent's executor does
    before its first job (part 4.4a); the calls that took it are left out of `fake.calls`, and its orphan clean-up is
    counted as done (a test that wants it calls `reap_orphans`). Its renewals are the test's (`executor.lease.step()`),
    never a thread."""
    fake_time = fake_time or FakeTime()
    runner = type('Runner', (), {'url': url})()
    executor = kubernetes.KubernetesExecutor(dict(options), runner=runner, transport=fake,
                                             environ=dict(environ or {}), clock=fake_time.clock,
                                             sleep=fake_time.sleep, renew_in_thread=False)
    if runner_id is not None:
        executor.bind(runner_id)
        if lock:
            assert executor.acquire_runner_lock(lambda: False)
            executor._reaped_for = executor.lease.acquisitions
            calls = getattr(fake, 'calls', None)
            if isinstance(calls, list):
                del calls[:]
    return executor


def default_options(**extra):
    options = {'namespace': NAMESPACE, 'image': PINNED_IMAGE, 'callback_url': 'https://dash.example'}
    options.update(extra)
    return options


def without_runner_label(manifest, runner_id=RUNNER_ID):
    """The manifest with the runner's label taken out of the Job's and the pod's labels (asserted present first)."""
    # Through JSON and not `copy.deepcopy`: the renderer puts one dict on the Job and on its pod, and a deep copy keeps
    # that sharing, so the label could be popped only once. Key order survives the round trip.
    out = json.loads(json.dumps(manifest))
    for labels in (out['metadata']['labels'], out['spec']['template']['metadata']['labels']):
        assert labels.pop(cluster_module.LABEL_RUNNER) == str(runner_id)
    return out


def fixture_text(manifest):
    """A manifest as the golden fixture writes it (tests/manual_scan_golden_manifests.py: indent 1, sorted keys)."""
    return json.dumps(manifest, indent=1, sort_keys=True)


class RecordingSink:
    """The sink the loop gives an executor (executors/base.py), recording what it is told."""

    def __init__(self):
        self.stages = {}
        self.logs = {}
        self.images = {}

    def stage(self, name, record):
        self.stages.setdefault(name, {}).update(record)

    def log(self, name, lines):
        self.logs.setdefault(name, []).extend(lines)

    def image(self, name, ref):
        self.images[name] = ref
