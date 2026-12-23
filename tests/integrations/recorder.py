"""INTG-03 part C1: record what the application sends to a provider, at `requests.sessions.Session.send`.

The characterization tests pin today's requests (method, URL, query, body, which credential header) and what the
code makes of each answer, before part C2 moves the GitLab paths behind `ScmProvider`/`IssueTracker` and
`IntegrationHttp`. They record at `Session.send` because both today's `requests.get(...)` and tomorrow's
`Session.request(...)` end there: the same test reads the same requests on both sides of the move.

`Recorder.on(method, path, *answers)` scripts the answers to one path (the path as sent, percent-encoding included,
without the query), used in order. A request nobody scripted is answered 599 and recorded in `unexpected`; the
recorder's cleanup fails the test on it, since the code under test usually catches every exception and would hide an
assertion raised from inside `send`. An answer is an `Answer`, an exception instance (raised from `send`, as a
refused connection or a timeout would be) or a callable taking the `Call` and returning either.

The credential never becomes text here: `Call` keeps the credential headers apart, out of its repr, and a test asks
`call.credential_is(name, value)` instead of comparing strings that would end up in a failure message.

Nothing is sent anywhere; the suite's conftest refuses any connection that is not to loopback anyway.
"""
import http
import json
import threading
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

import requests
from requests.structures import CaseInsensitiveDict

#: Header names (lower case) that carry a credential: kept out of `Call.headers` and out of every repr.
CREDENTIAL_HEADERS = frozenset({'private-token', 'authorization'})

#: The status a request nobody scripted is answered with.
UNSCRIPTED_STATUS = 599


@dataclass
class Answer:
    """One scripted answer: `body` is JSON when it is a dict or a list, text when a str, bytes as they are."""

    status: int
    body: object = None
    headers: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Call:
    """One request as `Session.send` got it."""

    method: str
    url: str                    # the full URL as sent
    host: str
    path: str                   # as sent: percent-encoding kept, no query
    query: tuple                # ((name, value), ...) in the order sent
    json: object                # the parsed JSON body, or None
    form: tuple                 # ((name, value), ...) of a form body, or ()
    header_names: frozenset     # lower case, credential headers included
    headers: dict               # lower-case name -> value, credential headers left out
    timeout: object = None
    #: What else `send` was given (`allow_redirects`, `verify`, `proxies`, ...); the characterization asserts none
    #: of it, the HTTP layer's own tests do.
    options: dict = field(default_factory=dict, repr=False, compare=False)
    credentials: dict = field(default_factory=dict, repr=False, compare=False)

    @property
    def params(self):
        return dict(self.query)

    def credential_header(self):
        """The name (lower case) of the credential header sent, or None."""
        names = sorted(self.credentials)
        return names[0] if len(names) == 1 else (tuple(names) or None)

    def credential_is(self, name, value):
        """Whether exactly one credential header was sent, it is `name`, and it carries `value`."""
        return list(self.credentials) == [name.lower()] and self.credentials[name.lower()] == value


class Recorder:
    """Scripted answers per path; every request recorded in `calls`."""

    def __init__(self):
        self.calls = []
        self.unexpected = []
        self._script = {}
        self._lock = threading.Lock()

    # -- script ------------------------------------------------------------------------------------------------------

    def on(self, method, path, *answers):
        """Answer `method path` with `answers`, one per request, in order."""
        with self._lock:
            self._script.setdefault((method.upper(), path), []).extend(answers)
        return self

    def install(self, test_case):
        """Patch `Session.send` for the rest of `test_case`; its cleanup fails the test on an unscripted request."""
        from unittest.mock import patch
        recorder = self

        def send(session, request, **kwargs):
            return recorder._send(request, kwargs)

        patcher = patch('requests.sessions.Session.send', new=send)
        patcher.start()
        test_case.addCleanup(self._check_nothing_unexpected, test_case)
        test_case.addCleanup(patcher.stop)
        return self

    # -- what was sent -----------------------------------------------------------------------------------------------

    def paths(self):
        return [(call.method, call.path) for call in self.calls]

    def writes(self):
        return [call for call in self.calls if call.method not in ('GET', 'HEAD')]

    # -- internals ---------------------------------------------------------------------------------------------------

    def _check_nothing_unexpected(self, test_case):
        if self.unexpected:
            test_case.fail('requests nobody scripted: %r' % [(c.method, c.path, c.query) for c in self.unexpected])

    def _send(self, request, kwargs):
        call = _call_of(request, kwargs)
        with self._lock:
            self.calls.append(call)
            queue = self._script.get((call.method, call.path))
            entry = queue.pop(0) if queue else None
            if entry is None:
                self.unexpected.append(call)
        if entry is None:
            return _response(request, Answer(UNSCRIPTED_STATUS, {'message': 'unscripted request'}))
        if callable(entry) and not isinstance(entry, Answer):
            entry = entry(call)
        if isinstance(entry, BaseException):
            raise entry
        return _response(request, entry)


def _call_of(request, kwargs):
    parts = urlsplit(request.url)
    names = frozenset(name.lower() for name in request.headers)
    headers, credentials = {}, {}
    for name, value in request.headers.items():
        (credentials if name.lower() in CREDENTIAL_HEADERS else headers)[name.lower()] = value
    body = request.body
    if isinstance(body, bytes):
        body = body.decode('utf-8', errors='replace')
    content_type = (headers.get('content-type') or '').lower()
    parsed_json, form = None, ()
    if body:
        if 'json' in content_type:
            parsed_json = json.loads(body)
        elif 'x-www-form-urlencoded' in content_type:
            form = tuple(parse_qsl(body, keep_blank_values=True))
    return Call(method=request.method.upper(), url=request.url, host=parts.hostname or '', path=parts.path,
                query=tuple(parse_qsl(parts.query, keep_blank_values=True)), json=parsed_json, form=form,
                header_names=names, headers=headers, timeout=kwargs.get('timeout'),
                options={k: v for k, v in kwargs.items() if k != 'timeout'}, credentials=credentials)


def _response(request, answer):
    headers = dict(answer.headers or {})
    body = answer.body
    if isinstance(body, (dict, list)):
        content = json.dumps(body).encode()
        headers.setdefault('Content-Type', 'application/json')
    elif isinstance(body, str):
        content = body.encode()
    elif body is None:
        content = b''
    else:
        content = bytes(body)
    response = requests.Response()
    response.status_code = answer.status
    try:
        response.reason = http.HTTPStatus(answer.status).phrase
    except ValueError:
        response.reason = 'Unknown'
    response._content = content
    response._content_consumed = True
    response.headers = CaseInsensitiveDict(headers)
    response.encoding = 'utf-8'
    response.url = request.url
    response.request = request
    return response
