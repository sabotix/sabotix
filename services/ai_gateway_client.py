"""INT-06 part G: the client of the AI gateway (docs/ai-gateway-protocol.md), the fourth AI provider.

The gateway answers AI review requests with the subscription's model access. This module is the HTTP side only: one
chat completion in, a `GatewayReply` or a `GatewayRefusal` out, and the usage read for "Test the connection". Which
requests are made, the cooldown that follows a refusal and the settings are `services/ai_gateway_service.py` and
`services/ai_review_service.py`.

The same outbound rules as the intel feed's client (`services/intel_feed_client.py`):

- One `requests.Session` per client, made in `AiGatewayClient._new_session` and nowhere else: that function is the
  `ai_gateway` path of Integrations › Connected features (`services/outbound_registry.py`).
- `trust_env` is on, so the proxy and a corporate CA bundle come from the pod. The key is set by an `AuthBase`, so a
  `.netrc` is never read and cannot replace it.
- No redirect is followed (a 3xx answer is a refusal), TLS verification is always on, the address is https (http only
  to this machine, the tests' server).
- The licence key, the prompt and the answer are in no log line, error text or stored value. A transport exception's
  text goes to the log only, masked, under a reference the refusal names.
- The gateway's own error sentence is never kept either: a refusal carries the gateway's code (one of
  `ai_gateway_protocol.ERROR_STATUS`), and the text shown to a person is ours (`ai_gateway_service.refusal_sentence`).

Nothing here decides what a refusal means for the other providers; it only reports it.
"""
import json
import logging
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

from services import ai_gateway_protocol as protocol
from services.intel_feed_client import FeedHttpError, _BearerAuth, _checked_base_url, _retry_after, is_licence_key

logger = logging.getLogger(__name__)

USER_AGENT_PRODUCT = 'ai-gateway/1'
#: Seconds to connect, and between two bytes of an answer (the same figures as the other AI providers' 60 s).
CONNECT_TIMEOUT = 10
READ_TIMEOUT = 60
#: The most of an answer that is read. A completion is at most 65 536 tokens; this is far above that and far below
#: anything a hostile server could use to fill memory.
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
#: A `rate_limited` answer is waited for once, up to this many seconds, and the same request is sent again with the
#: same Idempotency-Key (so it is counted once).
RATE_LIMIT_WAIT_MAX = 20

#: Codes of a `GatewayRefusal` the gateway did not send: what this side saw.
LOCAL_UNREACHABLE = 'unreachable'      # no usable answer: a connection, TLS or proxy error, a timeout
LOCAL_BAD_ANSWER = 'bad_answer'        # an answer that is not the protocol's (not JSON, no content, wrong shape)
LOCAL_REDIRECT = 'redirect'            # a 3xx answer, which is never followed
LOCAL_TOO_LARGE = 'too_large'          # the prompt does not fit the body limit; nothing was sent (same code as 413)
LOCAL_CODES = frozenset({LOCAL_UNREACHABLE, LOCAL_BAD_ANSWER, LOCAL_REDIRECT})

_REQUEST_ID = re.compile(r'^gw_[0-9a-f]{12}$')
_MODEL = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$')
_PERIODS = frozenset({'month', 'licence'})
_STATES = frozenset({'active', 'grace'})


@dataclass(frozen=True)
class GatewayUsage:
    """The customer's count and limit as the gateway reports it (`GET /ai/v1/usage`, or the usage headers of a
    completion). `limit` and `resets_at` are None when there is none; `state` only comes from `/usage`."""
    used: int | None
    limit: int | None
    period: str | None
    resets_at: datetime | None
    state: str | None = None
    tokens_month: int | None = None


@dataclass(frozen=True)
class GatewayReply:
    """One good answer: the text, why it stopped, the tokens the provider reported, the model that served it (as the
    gateway names it) and the usage after this review."""
    content: str
    finish_reason: str | None
    total_tokens: int | None
    model: str | None
    request_id: str | None
    usage: GatewayUsage | None


@dataclass(frozen=True)
class GatewayRefusal:
    """An answer that is not a completion: the gateway's error (`code`, one of `ERROR_STATUS`), or what this side saw
    instead (`LOCAL_CODES`). No text of the gateway's is kept. `status` is the HTTP status, 0 when none arrived.
    `sent` says whether the request left this process (a prompt that was too large for the body limit never did).
    """
    code: str
    status: int = 0
    resets_at: datetime | None = None
    retry_after: int | None = None
    reason: str | None = None           # licence_inactive: unpaid, expired, suspended, revoked
    request_id: str | None = None
    reference: str | None = None        # the log line of a transport failure
    usage: GatewayUsage | None = None
    sent: bool = True


def gateway_base_url(feed_url) -> str:
    """`https://<feed host>/ai/v1/` from the feed address (the gateway answers on the feed's host, protocol section
    1). Raises FeedHttpError(INSECURE_URL or NOT_CONFIGURED) for an address the feed client would refuse."""
    base = _checked_base_url(feed_url)
    parts = urlsplit(base)
    return f'{parts.scheme}://{parts.netloc}{protocol.PATH_PREFIX}/'


def is_usable_configuration(feed_url, key) -> bool:
    """Whether the address and the key could make a client. Reads no setting and sends nothing."""
    try:
        gateway_base_url(feed_url)
    except FeedHttpError:
        return False
    return is_licence_key(key)


def _aware(value):
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def parse_moment(value) -> datetime | None:
    """An RFC 3339 UTC time from the gateway, as an aware datetime; None for anything else."""
    if not isinstance(value, str) or not 10 <= len(value) <= 40:
        return None
    try:
        return _aware(datetime.fromisoformat(value.strip().replace('Z', '+00:00'))).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        # OverflowError: a time at the edge of the calendar whose offset takes it out of range
        return None


def _whole(value, *, maximum=10 ** 12):
    """A non-negative whole number from a header or a JSON field, or None. A bool is not a number here."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.strip().isdigit() and len(value.strip()) <= 13:
        number = int(value.strip())
    else:
        return None
    return number if 0 <= number <= maximum else None


def usage_from_headers(headers) -> GatewayUsage | None:
    """The `X-Secops-AI-*` headers of a completion (or of a `limit_reached` answer), or None when there are none. The
    limit and the reset are absent for a licence that has none."""
    used = _whole(headers.get('X-Secops-AI-Used'))
    if used is None:
        return None
    period = (headers.get('X-Secops-AI-Period') or '').strip().lower()
    return GatewayUsage(used=used, limit=_whole(headers.get('X-Secops-AI-Limit')),
                        period=period if period in _PERIODS else None,
                        resets_at=parse_moment(headers.get('X-Secops-AI-Resets-At')))


def _request_id(value):
    return value if isinstance(value, str) and _REQUEST_ID.match(value) else None


class AiGatewayClient:
    """The connection to the gateway. `feed_url` is the intel feed address (the gateway is on its host), `licence_key`
    the installation's feed key (INT-06 K2 a: one key). `sleep` is for the tests. Not for concurrent use: one request
    after another."""

    def __init__(self, feed_url, licence_key, *, installation_id, version=None, sleep=None):
        self.base_url = gateway_base_url(feed_url)
        if not is_licence_key(licence_key):
            raise ValueError('the licence key is empty or not in the form of a bearer token')
        if version is None:
            from utils.helpers import get_app_version
            version = get_app_version()
        self.installation_id = installation_id
        self.user_agent = f"secops-center/{re.sub(r'[^A-Za-z0-9._+-]', '-', str(version))} {USER_AGENT_PRODUCT}"
        self._sleep = sleep or time.sleep
        self._session = self._new_session(_BearerAuth(licence_key))

    def _new_session(self, auth):
        """The client's HTTP session: the one place this module reaches another host (Connected features,
        `ai_gateway`)."""
        session = requests.Session()
        session.trust_env = True            # HTTPS_PROXY, NO_PROXY and REQUESTS_CA_BUNDLE from the environment
        session.verify = True               # never turned off
        # No redirect is followed (allow_redirects=False on every request); with no redirect target the 3xx answer
        # comes back unread and `_refusal` names it. The same arrangement as the feed client's session.
        session.get_redirect_target = lambda response: None
        session.max_redirects = 0
        session.auth = auth
        session.headers.update({'User-Agent': self.user_agent, 'Accept': 'application/json'})
        return session

    def close(self):
        self._session.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- what a caller asks for -------------------------------------------------------------------------------------

    def chat(self, prompt, *, flow, subject, max_tokens=None) -> 'GatewayReply | GatewayRefusal':
        """One chat completion (`POST /ai/v1/chat/completions`) for the flow `review`, `triage` or `parser_builder`.

        The Idempotency-Key is made here from the installation id, the flow, the subject and the prompt
        (`ai_gateway_protocol.idempotency_key`), so every send of the same review carries the same one. A prompt that
        does not fit the body limit is not sent and not cut (`GatewayRefusal(too_large, sent=False)`); the review
        fails. A `rate_limited` answer is waited for once (the same key, so it counts once); every other answer is
        returned, never raised.
        """
        key = protocol.idempotency_key(self.installation_id, flow, subject, prompt)
        body = {'messages': [{'role': 'user', 'content': prompt}]}
        if max_tokens is not None:
            body['max_tokens'] = int(max_tokens)
        data = json.dumps(body, ensure_ascii=False).encode('utf-8')
        if len(data) > protocol.MAX_BODY_BYTES:
            return GatewayRefusal(LOCAL_TOO_LARGE, sent=False)
        headers = {'Content-Type': 'application/json', 'Idempotency-Key': key, 'X-Secops-Flow': flow}
        outcome = self._send('POST', 'chat/completions', headers=headers, data=data)
        if isinstance(outcome, GatewayRefusal) and outcome.code == 'rate_limited':
            self._sleep(min(max(outcome.retry_after or 1, 1), RATE_LIMIT_WAIT_MAX))
            outcome = self._send('POST', 'chat/completions', headers=headers, data=data)
        return outcome

    def usage(self) -> 'GatewayUsage | GatewayRefusal':
        """`GET /ai/v1/usage`: the count and the limit. Counts as no review."""
        return self._send('GET', 'usage')

    # -- one request ------------------------------------------------------------------------------------------------

    def _send(self, method, path, *, headers=None, data=None):
        url = self.base_url + path
        try:
            response = self._session.request(method, url, headers=headers or {}, data=data, stream=True,
                                             allow_redirects=False, verify=True,
                                             timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))
        except (requests.RequestException, OSError) as exc:
            return self._unreachable(path, exc)
        try:
            status = response.status_code
            if status == 200:
                return self._good(path, response)
            return self._refusal(path, response)
        finally:
            response.close()

    def _unreachable(self, path, exc):
        """A transport failure: the class goes to the caller, the text (masked) to the log, under a reference."""
        from services.outbound_registry import mask_credentials
        reference = uuid.uuid4().hex[:12]
        logger.warning('[AI-GATEWAY] %s failed: %s: %s (reference %s)', path, type(exc).__name__,
                       mask_credentials(str(exc))[:300], reference)
        return GatewayRefusal(LOCAL_UNREACHABLE, reference=reference)

    def _read_json(self, response):
        """The answer's body as a JSON object, or None. At most MAX_RESPONSE_BYTES are read."""
        declared = (response.headers.get('Content-Length') or '').strip()
        if declared.isdigit() and int(declared) > MAX_RESPONSE_BYTES:
            return None
        body = bytearray()
        try:
            for chunk in response.iter_content(65536):
                body += chunk
                if len(body) > MAX_RESPONSE_BYTES:
                    return None
            parsed = json.loads(bytes(body).decode('utf-8'))
        except (requests.RequestException, OSError, UnicodeDecodeError, ValueError, RecursionError):
            return None
        return parsed if isinstance(parsed, dict) else None

    def _bad_answer(self, path, status):
        reference = uuid.uuid4().hex[:12]
        logger.warning('[AI-GATEWAY] %s: HTTP %s with an answer that is not the protocol\'s (reference %s)', path,
                       status, reference)
        return GatewayRefusal(LOCAL_BAD_ANSWER, status=status, reference=reference)

    def _good(self, path, response):
        data = self._read_json(response)
        if data is None:
            return self._bad_answer(path, 200)
        request_id = _request_id(response.headers.get('X-Request-Id'))
        if path == 'usage':
            return self._usage_from_body(path, data)
        choices = data.get('choices')
        choice = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else None
        message = choice.get('message') if choice else None
        content = message.get('content') if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            return self._bad_answer(path, 200)
        finish = choice.get('finish_reason')
        usage = data.get('usage') if isinstance(data.get('usage'), dict) else {}
        model = data.get('model')
        reply = GatewayReply(
            content=content,
            finish_reason=finish if isinstance(finish, str) and len(finish) <= 40 else None,
            total_tokens=_whole(usage.get('total_tokens')),
            model=model if isinstance(model, str) and _MODEL.match(model) else None,
            request_id=request_id,
            usage=usage_from_headers(response.headers))
        logger.info('[AI-GATEWAY] completion served (request %s, tokens %s)', request_id or '-', reply.total_tokens)
        return reply

    def _usage_from_body(self, path, data):
        period = data.get('period')
        state = data.get('state')
        used = _whole(data.get('used'))
        if used is None:
            return self._bad_answer(path, 200)
        return GatewayUsage(used=used, limit=_whole(data.get('limit')),
                            period=period if period in _PERIODS else None,
                            resets_at=parse_moment(data.get('resets_at')),
                            state=state if state in _STATES else None,
                            tokens_month=_whole(data.get('tokens_month')))

    def _refusal(self, path, response):
        """An answer that is not a 200: the gateway's error envelope when it is one, else a status-only refusal."""
        status = response.status_code
        request_id = _request_id(response.headers.get('X-Request-Id'))
        retry_after = _retry_after(response)
        usage = usage_from_headers(response.headers)
        if 300 <= status < 400:
            logger.warning('[AI-GATEWAY] %s: HTTP %s, a redirect, which is not followed', path, status)
            return GatewayRefusal(LOCAL_REDIRECT, status=status, request_id=request_id)
        data = self._read_json(response)
        error = data.get('error') if isinstance(data, dict) and isinstance(data.get('error'), dict) else {}
        code = error.get('code')
        if code not in protocol.ERROR_STATUS:
            code = _code_of_status(status)
        reason = error.get('reason')
        refusal = GatewayRefusal(
            code=code, status=status,
            resets_at=parse_moment(error.get('resets_at')) or (usage.resets_at if usage else None),
            retry_after=int(retry_after) if retry_after is not None else None,
            reason=reason if reason in ('unpaid', 'expired', 'suspended', 'revoked') else None,
            request_id=_request_id(error.get('request_id')) or request_id, usage=usage)
        logger.warning('[AI-GATEWAY] %s: HTTP %s %s (request %s)', path, status, code, refusal.request_id or '-')
        return refusal


def _code_of_status(status):
    """The code to use for an answer without a (known) error code, from its status: the protocol's own table."""
    if status == 401:
        return 'key_rejected'
    if status == 402:
        return 'licence_inactive'
    if status == 429:
        return 'rate_limited'
    if status in (413, 404, 405, 422, 502):
        return {413: 'too_large', 404: 'not_found', 405: 'method_not_allowed', 422: 'bad_request',
                502: 'upstream_failed'}[status]
    if status == 403:
        return 'right_missing'
    return 'unavailable' if status >= 500 else LOCAL_BAD_ANSWER
