"""One HTTP client for the runner protocol, over `urllib` (standard library only).

Rules this module keeps:
- TLS is verified (`ssl.create_default_context`), with an optional CA file, as the rest of the runner does it.
- Every call has a timeout, and an answer body is read up to RESPONSE_MAX_BYTES.
- The runner token and the job token travel in a JSON body or in the JOB-TOKEN header, never in a URL; no log line and
  no exception message of this module carries a token, a URL, a request body or an answer body. Exceptions are raised
  `from None`, so a traceback does not show urllib's own exception (which holds the URL and the headers) either.
- A redirect is followed only when it keeps the method and the body (307, 308) and stays on the same scheme, host and
  port; any other redirect is refused before a connection to its target is opened.

All wire details come from `protocol`.
"""
import http.client
import json
import logging
import platform
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from . import protocol

log = logging.getLogger('runner_agent.client')

#: Seconds for one call (connect and each read). Not in the design: the dashboard answers every runner call at once
#: (no long polling), so this only bounds a dead connection.
REQUEST_TIMEOUT_SECONDS = 30
#: The largest answer read. A job answer carries step lists, credentials and at most one OpenAPI document
#: (768 KiB in the existing runner, ZAP_API_DOCUMENT_MAX_BYTES); 4 MiB leaves room and bounds a broken answer.
RESPONSE_MAX_BYTES = 4 * 1024 * 1024
#: Same-origin 307/308 hops followed at most.
MAX_REDIRECTS = 3


class ClientError(Exception):
    """A runner call did not succeed. `endpoint` is a fixed label, `status` the HTTP status when there was one."""

    def __init__(self, message, endpoint=None, status=None):
        super().__init__(message)
        self.endpoint = endpoint
        self.status = status


class Forbidden(ClientError):
    """403: the token is not valid for this call (runner deleted or token reset; job no longer held by this runner)."""


class LicenceLocked(ClientError):
    """403 with `licence_not_valid`: the installation has no valid licence. Not a refused token: the agent takes no job
    and keeps its token, and a running job is not given up for it (it is retried like an outage)."""


class BodyRefused(ClientError):
    """400 or 413 to a state report: the dashboard did not accept its body (a stage name or record it refuses, or a
    body over its limit). The state itself is sent again without the stage records and images."""


class Unavailable(ClientError):
    """5xx, 429, a connection or TLS error, or a timeout: try again later with back-off."""


class ProtocolError(ClientError):
    """An answer the protocol does not allow (unexpected status, malformed body)."""


class RedirectRefused(ClientError):
    """The dashboard answered with a redirect this client does not follow."""


@dataclass
class VerifyResult:
    runner_id: int
    name: str
    tag_list: list
    run_untagged: bool
    contract_min: int
    contract_max: int
    feed_mode: bool

    def accepts_contract(self, contract=protocol.CONTRACT):
        return self.contract_min is None or self.contract_max is None or \
            self.contract_min <= contract <= self.contract_max


@dataclass
class JobRequestResult:
    #: `job` (201), `none` (204) or `conflict` (409: a lease race lost, ask again at once).
    kind: str
    job: dict = field(default=None, repr=False)
    feed_mode: bool = None
    #: `(min, max)` when the dashboard said it cannot serve this runner's contract.
    contract_range: tuple = None


@dataclass
class JobAnswer:
    #: `running` or `canceling`; None when the header was missing.
    job_status: str = None
    trace_interval: int = None


@dataclass
class TraceAnswer:
    #: `accepted` (202), `range` (416: start again at `received`), `too_large` (413) or `refused` (400: the dashboard
    #: does not take this stage's trace, for example a stage name it does not know).
    outcome: str
    received: int = None
    job_status: str = None
    trace_interval: int = None


def _origin(url):
    parts = urllib.parse.urlsplit(url)
    default = {'http': 80, 'https': 443}.get(parts.scheme)
    try:
        port = parts.port or default
    except ValueError:
        port = None
    return parts.scheme, (parts.hostname or '').lower(), port


class _SameOriginRedirects(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        endpoint = getattr(req, 'runner_endpoint', None)
        if code not in protocol.FOLLOWED_REDIRECTS or _origin(newurl) != _origin(req.full_url):
            fp.close()
            raise RedirectRefused(f'{endpoint}: the dashboard answered with a redirect that is not followed '
                                  f'({code}); only 307 and 308 to the same scheme, host and port are.',
                                  endpoint=endpoint, status=code)
        follow = urllib.request.Request(newurl, data=req.data, headers=dict(req.headers), method=req.get_method())
        follow.runner_endpoint = endpoint
        return follow


def user_agent(version):
    return f'scan-runner/{version} ({sys.platform}; {platform.machine() or "unknown"})'


class RunnerClient:
    """The five runner calls. `base_url` is the dashboard's validated URL (config.validate_url)."""

    def __init__(self, base_url, *, ca_file=None, timeout=REQUEST_TIMEOUT_SECONDS, version='unknown',
                 use_env_proxy=True):
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout
        self.user_agent = user_agent(version)
        context = ssl.create_default_context(cafile=ca_file or None)
        proxies = urllib.request.ProxyHandler() if use_env_proxy else urllib.request.ProxyHandler({})
        self._opener = urllib.request.build_opener(proxies, urllib.request.HTTPSHandler(context=context),
                                                   _SameOriginRedirects())

    # -- transport ------------------------------------------------------------------------------------------------------

    def _url(self, path, query=None):
        url = self.base_url + protocol.API_PREFIX + path
        if query:
            url += '?' + urllib.parse.urlencode(query)
        return url

    def _call(self, endpoint, method, path, *, body=b'', headers=None, query=None):
        """(status, headers, body bytes). Raises Unavailable, RedirectRefused or ProtocolError; never a urllib error."""
        request = urllib.request.Request(self._url(path, query), data=body, method=method,
                                         headers={protocol.HEADER_USER_AGENT: self.user_agent,
                                                  protocol.HEADER_ACCEPT: protocol.CONTENT_TYPE_JSON,
                                                  **(headers or {})})
        request.runner_endpoint = endpoint
        try:
            response = self._opener.open(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            response = exc
        except ClientError:
            raise
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, ssl.SSLError):
                raise Unavailable(f'{endpoint}: the TLS connection to the dashboard failed '
                                  f'({type(exc.reason).__name__}).', endpoint=endpoint) from None
            raise Unavailable(f'{endpoint}: the dashboard could not be reached ({type(exc.reason).__name__}).',
                              endpoint=endpoint) from None
        except (socket.timeout, TimeoutError):
            raise Unavailable(f'{endpoint}: the dashboard did not answer in time.', endpoint=endpoint) from None
        except (http.client.HTTPException, OSError) as exc:
            raise Unavailable(f'{endpoint}: the connection to the dashboard failed ({type(exc).__name__}).',
                              endpoint=endpoint) from None
        try:
            with response:
                status = response.getcode()
                answer_headers = response.headers
                data = response.read(RESPONSE_MAX_BYTES + 1)
        except (socket.timeout, TimeoutError, http.client.HTTPException, OSError) as exc:
            raise Unavailable(f'{endpoint}: the answer of the dashboard was cut off ({type(exc).__name__}).',
                              endpoint=endpoint) from None
        if len(data or b'') > RESPONSE_MAX_BYTES:
            raise ProtocolError(f'{endpoint}: the answer of the dashboard is larger than {RESPONSE_MAX_BYTES} bytes.',
                                endpoint=endpoint, status=status)
        if 300 <= status < 400:
            raise RedirectRefused(f'{endpoint}: the dashboard answered with a redirect that is not followed '
                                  f'({status}); only 307 and 308 to the same scheme, host and port are.',
                                  endpoint=endpoint, status=status)
        log.debug('%s: %s', endpoint, status)
        return status, answer_headers, data or b''

    def _json_call(self, endpoint, method, path, payload):
        body = json.dumps(payload, separators=(',', ':')).encode('utf-8')
        return self._call(endpoint, method, path, body=body,
                          headers={protocol.HEADER_CONTENT_TYPE: protocol.CONTENT_TYPE_JSON})

    @staticmethod
    def _error_code(data):
        """The `error` word of a refusal's JSON body, or None. Only a fixed word is returned, never other text."""
        try:
            value = json.loads((data or b'').decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            return None
        code = value.get(protocol.FIELD_ERROR) if isinstance(value, dict) else None
        return code if isinstance(code, str) and len(code) <= 64 else None

    @classmethod
    def _unexpected(cls, endpoint, status, data=b''):
        if status == protocol.STATUS_FORBIDDEN:
            if cls._error_code(data) == protocol.ERROR_LICENCE_NOT_VALID:
                return LicenceLocked(f'{endpoint}: the dashboard has no valid licence (403); no job is taken until it '
                                     'has one.', endpoint=endpoint, status=status)
            return Forbidden(f'{endpoint}: the dashboard refused the token (403).', endpoint=endpoint, status=status)
        if status == protocol.STATUS_TOO_MANY or status >= 500:
            return Unavailable(f'{endpoint}: the dashboard answered {status}; trying again later.',
                               endpoint=endpoint, status=status)
        return ProtocolError(f'{endpoint}: the dashboard answered {status}, which this runner does not expect.',
                             endpoint=endpoint, status=status)

    @staticmethod
    def _object(endpoint, status, data):
        try:
            value = json.loads(data.decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            raise ProtocolError(f'{endpoint}: the answer of the dashboard is not JSON.', endpoint=endpoint,
                                status=status) from None
        if not isinstance(value, dict):
            raise ProtocolError(f'{endpoint}: the answer of the dashboard is not a JSON object.', endpoint=endpoint,
                                status=status)
        return value

    @staticmethod
    def _job_headers(headers):
        status = (headers.get(protocol.HEADER_JOB_STATUS) or '').strip().lower() or None
        interval = (headers.get(protocol.HEADER_TRACE_INTERVAL) or '').strip()
        return status, int(interval) if interval.isdigit() else None

    # -- the calls ------------------------------------------------------------------------------------------------------

    def verify(self, token, system_id, info):
        endpoint = 'runners/verify'
        status, headers, data = self._json_call(endpoint, protocol.METHOD_VERIFY, protocol.PATH_VERIFY, {
            protocol.FIELD_TOKEN: token, protocol.FIELD_SYSTEM_ID: system_id, protocol.FIELD_INFO: info})
        if status != protocol.STATUS_OK:
            raise self._unexpected(endpoint, status, data)
        body = self._object(endpoint, status, data)
        feed = protocol.parse_feed_mode(headers.get(protocol.HEADER_FEED_MODE))
        if feed is None and isinstance(body.get(protocol.VERIFY_FEED_MODE), bool):
            feed = body[protocol.VERIFY_FEED_MODE]

        def _int(key):
            value = body.get(key)
            return value if isinstance(value, int) and not isinstance(value, bool) else None

        tags = body.get(protocol.VERIFY_TAG_LIST)
        return VerifyResult(runner_id=_int(protocol.VERIFY_ID),
                            name=body.get(protocol.VERIFY_NAME) if isinstance(body.get(protocol.VERIFY_NAME), str)
                            else '',
                            tag_list=[t for t in tags if isinstance(t, str)] if isinstance(tags, list) else [],
                            run_untagged=body.get(protocol.VERIFY_RUN_UNTAGGED) is not False,
                            contract_min=_int(protocol.VERIFY_CONTRACT_MIN),
                            contract_max=_int(protocol.VERIFY_CONTRACT_MAX),
                            feed_mode=feed)

    def reset_token(self, token):
        """The new runner token; the old one stops working when the dashboard answers."""
        endpoint = 'runners/reset_authentication_token'
        status, _headers, data = self._json_call(endpoint, protocol.METHOD_RESET_TOKEN, protocol.PATH_RESET_TOKEN,
                                                 {protocol.FIELD_TOKEN: token})
        if status != protocol.STATUS_OK:
            raise self._unexpected(endpoint, status, data)
        fresh = self._object(endpoint, status, data).get(protocol.RESET_TOKEN)
        if not isinstance(fresh, str) or not fresh.startswith(protocol.RUNNER_TOKEN_PREFIX):
            raise ProtocolError(f'{endpoint}: the answer of the dashboard holds no runner token.', endpoint=endpoint,
                                status=status)
        return fresh

    def request_job(self, token, system_id, info):
        endpoint = 'jobs/request'
        status, headers, data = self._json_call(endpoint, protocol.METHOD_REQUEST_JOB, protocol.PATH_REQUEST_JOB, {
            protocol.FIELD_TOKEN: token, protocol.FIELD_SYSTEM_ID: system_id, protocol.FIELD_INFO: info})
        feed = protocol.parse_feed_mode(headers.get(protocol.HEADER_FEED_MODE)) if headers is not None else None
        if status == protocol.STATUS_JOB:
            job = self._object(endpoint, status, data)
            return JobRequestResult('job', job=job, feed_mode=feed)
        if status == protocol.STATUS_NO_JOB:
            return JobRequestResult('none', feed_mode=feed,
                                    contract_range=protocol.parse_contract_range(
                                        headers.get(protocol.HEADER_CONTRACT_RANGE)))
        if status == protocol.STATUS_LEASE_RACE:
            return JobRequestResult('conflict', feed_mode=feed)
        raise self._unexpected(endpoint, status, data)

    def update_job(self, job_id, job_token, state, failure_reason=None, stages=None, images=None):
        endpoint = 'jobs/update'
        if state not in protocol.STATES:
            raise ValueError('unknown job state')
        payload = {protocol.FIELD_TOKEN: job_token, protocol.FIELD_STATE: state}
        if failure_reason is not None:
            if failure_reason not in protocol.FAILURE_REASONS:
                raise ValueError('unknown failure reason')
            payload[protocol.FIELD_FAILURE_REASON] = failure_reason
        if stages:
            payload[protocol.FIELD_STAGES] = stages
        if images:
            payload[protocol.FIELD_IMAGES] = images
        body = json.dumps(payload, separators=(',', ':')).encode('utf-8')
        if len(body) > protocol.UPDATE_BODY_MAX_BYTES:
            # The state matters more than the detail: send it without stages and images rather than not at all.
            log.warning('%s: the stage report of job %s is too large and is left out of this report.', endpoint,
                        int(job_id))
            payload.pop(protocol.FIELD_STAGES, None)
            payload.pop(protocol.FIELD_IMAGES, None)
            body = json.dumps(payload, separators=(',', ':')).encode('utf-8')
        status, headers, data = self._call(endpoint, protocol.METHOD_UPDATE_JOB, protocol.job_path(job_id),
                                           body=body, headers={protocol.HEADER_CONTENT_TYPE: protocol.CONTENT_TYPE_JSON})
        if status in (protocol.STATUS_BAD_REQUEST, protocol.STATUS_TOO_LARGE):
            raise BodyRefused(f'{endpoint}: the dashboard did not accept the state report of job {int(job_id)} '
                              f'({status}).', endpoint=endpoint, status=status)
        if status != protocol.STATUS_OK:
            raise self._unexpected(endpoint, status, data)
        job_status, interval = self._job_headers(headers)
        return JobAnswer(job_status=job_status, trace_interval=interval)

    def patch_trace(self, job_id, job_token, stage, data, start):
        endpoint = 'jobs/trace'
        if not data:
            raise ValueError('empty trace chunk')
        status, headers, answer = self._call(
            endpoint, protocol.METHOD_TRACE, protocol.trace_path(job_id), body=bytes(data),
            query={protocol.TRACE_STAGE_PARAM: stage},
            headers={protocol.HEADER_JOB_TOKEN: job_token,
                     protocol.HEADER_CONTENT_RANGE: protocol.content_range(start, len(data)),
                     protocol.HEADER_CONTENT_TYPE: protocol.CONTENT_TYPE_TRACE})
        if status in (protocol.STATUS_ACCEPTED, protocol.STATUS_RANGE_MISMATCH):
            job_status, interval = self._job_headers(headers)
            received = protocol.parse_range(headers.get(protocol.HEADER_RANGE))
            if status == protocol.STATUS_RANGE_MISMATCH and received is None:
                raise ProtocolError(f'{endpoint}: the dashboard answered 416 without a usable Range header.',
                                    endpoint=endpoint, status=status)
            return TraceAnswer('accepted' if status == protocol.STATUS_ACCEPTED else 'range', received=received,
                               job_status=job_status, trace_interval=interval)
        if status in (protocol.STATUS_TOO_LARGE, protocol.STATUS_BAD_REQUEST):
            job_status, interval = self._job_headers(headers)
            return TraceAnswer('too_large' if status == protocol.STATUS_TOO_LARGE else 'refused',
                               job_status=job_status, trace_interval=interval)
        raise self._unexpected(endpoint, status, answer)
