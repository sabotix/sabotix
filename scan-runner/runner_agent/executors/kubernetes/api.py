"""A minimal Kubernetes API client for the Kubernetes executor (RUNNER-01 part 4.2b), standard library only.

Only the calls the executor makes, in the runner's own namespace: Jobs (create, get, list, delete), pods (list) and
their logs, Secrets and ConfigMaps (create or replace, delete, delete by label), and the runner lock's Lease (get,
create, replace; `lease.py`). The dashboard's `K8sApiClient`
(`services/k8s_scan_job_service.py`) makes the same calls for the direct path until part 4.5 removes it.

**In-cluster only.** The API server is `https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT`; the credential is
the pod's service account token, read from its standard path on every call (the kubelet rotates it) and never logged
or put into an error; the server's certificate is always verified against the pod's CA bundle and its host name. No
proxy is used for the API server (the proxy variables are the scan's, not the cluster's), and no redirect is followed.

Every call goes through one seam, `transport(method, path, body) -> (status, payload)`, as the dashboard's client
does: tests pass a fake, the runner uses `InClusterTransport`. A log read answers `{'raw': text}`.

Errors are `ApiError(status)`: the method, the kind of object, the status and the API's one-word `reason` when it gave
one, then the refusal's text (`refusal_text`): the Status `message` cut to `MESSAGE_MAX_CHARS` on one line, and the
`field` and `reason` of up to `CAUSES_MAX` of `details.causes`. An admission policy's refusal of a Job names the policy
and the rule there (RUNNER-01 F6: it used to read `422 Invalid` only). A Secret or a ConfigMap is the exception: a
refused create or replace of one gives the cause `field` and `reason` names only, never a `message` (the top one is the
causes' own messages joined, and a validation message can quote the value it refused). A request body is never echoed.
"""
import json
import os
import socket
import ssl
import urllib.error
import urllib.request
from urllib.parse import quote, urlencode

from ...config import ConfigError

SERVICE_ACCOUNT_DIR = '/var/run/secrets/kubernetes.io/serviceaccount'
TOKEN_PATH = f'{SERVICE_ACCOUNT_DIR}/token'
CA_PATH = f'{SERVICE_ACCOUNT_DIR}/ca.crt'
#: Seconds one API call may take (a log read included; it asks for a bounded number of bytes).
REQUEST_TIMEOUT_SECONDS = 15
#: The most one log read returns (the API server is asked for `limitBytes`; the client reads no more).
LOG_READ_MAX_BYTES = 64 * 1024
#: The most of any other answer the client reads (a list of this runner's Jobs or pods is far smaller).
ANSWER_MAX_BYTES = 8 * 1024 * 1024
#: A token file is small; anything larger is not one.
TOKEN_MAX_BYTES = 64 * 1024

#: The most characters of an API Status `message` that reach an error text. The longest refusal measured (a
#: ValidatingAdmissionPolicy naming its policy, binding and rule) was about 250 characters; 400 keeps a policy with a
#: longer rule whole and still bounds a log line (an API server can send 64 KiB).
MESSAGE_MAX_CHARS = 400
#: The most `details.causes` named in an error text, and the most of a cause's `field` and `reason`.
CAUSES_MAX = 5
CAUSE_FIELD_MAX_CHARS = 80
CAUSE_REASON_MAX_CHARS = 40
#: Kinds whose refusal text never carries a `message` (see the module text).
_NO_MESSAGE_KINDS = ('secrets', 'configmaps')

LOG_MARKER = '/log?'
#: The API group of the runner lock's Lease.
LEASE_GROUP = 'coordination.k8s.io/v1'


def _one_line(text, limit):
    """`text` on one line, control and other non-printable characters turned into spaces, runs of space collapsed and
    cut to `limit` characters (`...` marks a cut)."""
    text = ''.join(ch if ch.isprintable() else ' ' for ch in str(text))
    text = ' '.join(text.split())
    return text if len(text) <= limit else text[:max(limit - 3, 0)].rstrip() + '...'


def refusal_text(payload, kind):
    """What an API `Status` body says about a refused call, for an error text: ' <message>' and ' [causes: <field>
    <reason>; ...]' as present, or ''. Never raises on an odd body; `kind` is `_kind(path)`."""
    if not isinstance(payload, dict):
        return ''
    parts = []
    message = payload.get('message')
    if isinstance(message, str) and kind.split('/', 1)[0] not in _NO_MESSAGE_KINDS:
        message = _one_line(message, MESSAGE_MAX_CHARS)
        if message:
            parts.append(message)
    details = payload.get('details')
    causes = details.get('causes') if isinstance(details, dict) else None
    named = []
    for cause in (causes if isinstance(causes, list) else [])[:CAUSES_MAX]:
        if not isinstance(cause, dict):
            continue
        field, why = cause.get('field'), cause.get('reason')
        field = _one_line(field, CAUSE_FIELD_MAX_CHARS) if isinstance(field, str) else ''
        why = _one_line(why, CAUSE_REASON_MAX_CHARS) if isinstance(why, str) else ''
        if field or why:
            named.append(f'{field} {why}'.strip())
    if named:
        parts.append(f'[causes: {"; ".join(named)}]')
    return (': ' + ' '.join(parts)) if parts else ''


class ApiError(Exception):
    """A Kubernetes API call failed: `status` is the HTTP status, or None when no answer came."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def _kind(path):
    """The kind of object a path names, for an error sentence (`jobs`, `secrets`, `pods/log`, ...)."""
    parts = [part for part in path.split('?', 1)[0].split('/') if part]
    if 'namespaces' in parts:
        rest = parts[parts.index('namespaces') + 2:]
        if len(rest) >= 3:
            return f'{rest[0]}/{rest[2]}'
        if rest:
            return rest[0]
    return 'object'


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class InClusterTransport:
    """The real transport: the API server of the cluster the runner's pod runs in."""

    def __init__(self, environ=None, *, token_path=TOKEN_PATH, ca_path=CA_PATH, timeout=REQUEST_TIMEOUT_SECONDS):
        environ = os.environ if environ is None else environ
        host = (environ.get('KUBERNETES_SERVICE_HOST') or '').strip()
        port = (environ.get('KUBERNETES_SERVICE_PORT') or '443').strip()
        if not host:
            raise ConfigError('The kubernetes executor runs inside the cluster: KUBERNETES_SERVICE_HOST is not set.')
        if not port.isdigit():
            raise ConfigError('KUBERNETES_SERVICE_PORT is not a port number.')
        if not os.path.isfile(ca_path):
            raise ConfigError('The service account CA bundle is missing; the API server cannot be verified.')
        if not os.path.isfile(token_path):
            raise ConfigError('The service account token is missing (automountServiceAccountToken must be true for '
                              'the runner pod).')
        self.base = f'https://[{host}]:{port}' if ':' in host else f'https://{host}:{port}'
        self.token_path = token_path
        self.timeout = timeout
        context = ssl.create_default_context(cafile=ca_path)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                   urllib.request.HTTPSHandler(context=context), _NoRedirect())

    def _token(self):
        try:
            with open(self.token_path, 'rb') as handle:
                raw = handle.read(TOKEN_MAX_BYTES + 1)
        except OSError:
            raise ApiError('The service account token cannot be read.') from None
        token = raw.decode('ascii', errors='ignore').strip()
        if not token or len(raw) > TOKEN_MAX_BYTES:
            raise ApiError('The service account token cannot be read.')
        return token

    def request(self, method, path, body=None):
        headers = {'Authorization': f'Bearer {self._token()}', 'Accept': 'application/json'}
        data = None
        if body is not None:
            data = json.dumps(body).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        is_log = LOG_MARKER in path
        limit = LOG_READ_MAX_BYTES if is_log else ANSWER_MAX_BYTES
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                status = response.status
                raw = response.read(limit + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                raw = exc.read(64 * 1024)
            except (OSError, ValueError):
                raw = b''
            finally:
                exc.close()
        except (urllib.error.URLError, OSError, socket.timeout, ssl.SSLError, ValueError) as exc:
            # The exception's own text may carry the address; the kind of failure is enough.
            raise ApiError(f'Kubernetes API {method} {_kind(path)} got no answer ({type(exc).__name__}).') from None
        if is_log and status == 200:
            return status, {'raw': raw[:limit].decode('utf-8', errors='replace')}
        if len(raw) > limit:
            raise ApiError(f'Kubernetes API {method} {_kind(path)}: the answer is too large.', status=status)
        payload = None
        if raw:
            try:
                payload = json.loads(raw.decode('utf-8'))
            except ValueError:
                payload = None
        return status, payload


class KubernetesApi:
    """The calls of the Kubernetes executor, in one namespace."""

    def __init__(self, namespace, transport):
        self.namespace = namespace
        self._transport = transport

    def _request(self, method, path, body=None, allow=()):
        """One call. A 404 is returned as (404, None); `allow` lists the other statuses the caller handles."""
        call = self._transport.request if hasattr(self._transport, 'request') else self._transport
        status, payload = call(method, path, body)
        if status == 404 and 404 not in allow:
            return status, None
        if status >= 300 and status not in allow:
            reason = payload.get('reason') if isinstance(payload, dict) else None
            reason = reason if isinstance(reason, str) and reason.isalnum() and len(reason) <= 64 else None
            kind = _kind(path)
            raise ApiError(f'Kubernetes API {method} {kind} failed ({status}'
                           + (f' {reason}' if reason else '') + ')' + (refusal_text(payload, kind) or '.'),
                           status=status)
        return status, payload

    def _collection(self, group, kind):
        ns = quote(self.namespace, safe='')
        return f'/api/v1/namespaces/{ns}/{kind}' if group == '' else f'/apis/{group}/namespaces/{ns}/{kind}'

    def _item(self, group, kind, name):
        return f'{self._collection(group, kind)}/{quote(name, safe="")}'

    # -- Secrets and ConfigMaps -----------------------------------------------------------------------------------------

    def _apply(self, kind, name, body):
        """Create, or replace when it is already there (409: a retry of the same attempt)."""
        status, _ = self._request('POST', self._collection('', kind), body, allow=(409,))
        if status == 409:
            self._request('PUT', self._item('', kind, name), body)

    def apply_secret(self, body):
        self._apply('secrets', body['metadata']['name'], body)

    def apply_config_map(self, body):
        self._apply('configmaps', body['metadata']['name'], body)

    def delete_secret(self, name):
        self._request('DELETE', self._item('', 'secrets', name))

    def delete_config_map(self, name):
        self._request('DELETE', self._item('', 'configmaps', name))

    def delete_collection(self, kind, label_selector):
        """Delete every Secret or ConfigMap that carries the labels (`deletecollection`: nothing is read, so the runner
        needs no right to read Secrets)."""
        if kind not in ('secrets', 'configmaps'):
            raise ValueError('only Secrets and ConfigMaps are deleted by label')
        self._request('DELETE', self._collection('', kind) + '?' + urlencode({'labelSelector': label_selector}))

    # -- Jobs -----------------------------------------------------------------------------------------------------------

    def create_job(self, manifest):
        """(job, adopted): a 409 means the Job's name exists (a lost answer to an earlier create of this attempt); the
        existing Job is returned for the caller to check and adopt."""
        status, payload = self._request('POST', self._collection('batch/v1', 'jobs'), manifest, allow=(409,))
        if status == 409:
            existing = self.get_job(manifest['metadata']['name'])
            if existing is None:
                raise ApiError('Kubernetes API POST jobs: the Job exists but cannot be read.', status=409)
            return existing, True
        return payload, False

    def get_job(self, name):
        """The Job, or None when it does not exist."""
        _, payload = self._request('GET', self._item('batch/v1', 'jobs', name))
        return payload

    def delete_job(self, name):
        """Delete the Job and, first, its pods (`Foreground`: the Job object goes only once its pods are gone). A Job
        that is not there counts as deleted."""
        self._request('DELETE', self._item('batch/v1', 'jobs', name) + '?propagationPolicy=Foreground')

    def list_jobs(self, label_selector):
        _, payload = self._request('GET', self._collection('batch/v1', 'jobs') + '?'
                                   + urlencode({'labelSelector': label_selector}))
        return list((payload or {}).get('items') or [])

    # -- the runner lock (a Lease, part 4.4a finding F1) ---------------------------------------------------------------

    def get_lease(self, name):
        """The Lease, or None when it does not exist."""
        _, payload = self._request('GET', self._item(LEASE_GROUP, 'leases', name))
        return payload

    def create_lease(self, body):
        """The Lease as created, or None when one of that name exists already (409: another process created it first)."""
        status, payload = self._request('POST', self._collection(LEASE_GROUP, 'leases'), body, allow=(409,))
        return None if status == 409 else payload

    def replace_lease(self, name, body):
        """The Lease as written, or None when it changed since `body`'s resourceVersion was read (409) or is gone (404).
        Every write carries the resourceVersion it was based on, so two processes never both win."""
        status, payload = self._request('PUT', self._item(LEASE_GROUP, 'leases', name), body, allow=(409,))
        return None if status in (404, 409) else payload

    # -- pods -----------------------------------------------------------------------------------------------------------

    def list_pods(self, label_selector):
        _, payload = self._request('GET', self._collection('', 'pods') + '?'
                                   + urlencode({'labelSelector': label_selector, 'limit': 20}))
        return list((payload or {}).get('items') or [])

    def pod_log(self, pod, container, *, since_time=None, limit_bytes=LOG_READ_MAX_BYTES):
        """One container's log with RFC 3339 line times, at most `limit_bytes`: from its first line, or from the second
        `since_time` (RFC 3339) on, oldest first. None when the pod or the container's log is not there (404, or 400:
        a container that has not started)."""
        limit = max(1, min(int(limit_bytes), LOG_READ_MAX_BYTES))
        query = {'container': container, 'limitBytes': limit, 'timestamps': 'true'}
        if since_time:
            query['sinceTime'] = since_time
        path = self._item('', 'pods', pod) + '/log?' + urlencode(query)
        status, payload = self._request('GET', path, allow=(400,))
        if status in (400, 404) or not isinstance(payload, dict):
            return None
        return str(payload.get('raw') or '')[:limit]


def label_selector(labels):
    """`k=v,k=v` of a label mapping (keys sorted, so a selector reads the same each time)."""
    return ','.join(f'{key}={labels[key]}' for key in sorted(labels))


def job_condition(job_object, condition_type):
    for condition in ((job_object or {}).get('status') or {}).get('conditions') or []:
        if condition.get('type') == condition_type and condition.get('status', 'True') == 'True':
            return condition
    return None


def job_phase(job_object):
    """pending, running, complete, failed or gone (the dashboard's `k8s_scan_job_service.job_phase`)."""
    if not job_object:
        return 'gone'
    status = job_object.get('status') or {}
    if status.get('completionTime') or job_condition(job_object, 'Complete'):
        return 'complete'
    if job_condition(job_object, 'Failed'):
        return 'failed'
    if status.get('active'):
        return 'running'
    return 'pending'
