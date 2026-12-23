"""INTG-03 part A test helper: a GitLab-shaped HTTP server on 127.0.0.1, for the HTTP layer's real-socket tests.

The pattern is `tests/intel_feed_http_support.FeedServer`'s: its own thread, a free port, an optional certificate
(`make_certificates` from that module), a log of every request (`seen`) and scripted answers per method and path
(`on`). A request nothing is scripted for is answered 404 with GitLab's body. It also takes the part of a proxy:
an absolute-form request target (plain HTTP through a proxy) is recorded as such, and a `CONNECT` (HTTPS through a
proxy) is recorded and refused with 403 unless scripted, since this server tunnels nothing.

As a context manager it stops serving, cuts the connections it still holds and joins its thread, so no test leaves
a thread behind (conftest's LingeringThreadWarning). Nothing here reaches another host.
"""
import json
import socket
import ssl
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit


@dataclass
class Seen:
    """One request as the server got it."""

    method: str
    target: str             # as sent: an absolute URL when it came through a proxy, host:port for CONNECT
    path: str               # without the query
    query: dict
    headers: dict           # lower-case names
    body: bytes = b''

    @property
    def proxied(self):
        return self.method == 'CONNECT' or self.target.startswith(('http://', 'https://'))

    @property
    def json(self):
        return json.loads(self.body) if self.body else None


@dataclass
class Rule:
    method: str
    path: str
    status: int = 200
    body: object = None
    headers: dict = field(default_factory=dict)
    times: int | None = 1           # None: every time
    drop: bool = False              # close the connection without an answer


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = True
    ssl_context = None
    fake = None

    def get_request(self):
        connection, address = super().get_request()
        if self.ssl_context is not None:
            connection = self.ssl_context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False)
        return connection, address

    def handle_error(self, request, client_address):
        # A client that refuses the certificate, or goes away mid-answer, is part of what the tests do.
        self.fake.errors += 1


class _Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 10

    def setup(self):
        if isinstance(self.request, ssl.SSLSocket):
            self.request.settimeout(self.timeout)
            self.request.do_handshake()
        super().setup()
        self.server.fake._opened(self.connection)

    def finish(self):
        try:
            super().finish()
        finally:
            self.server.fake._closed(self.connection)

    def _serve(self):
        self.server.fake._serve(self)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_CONNECT = _serve     # noqa: N815

    def log_message(self, format, *args):     # noqa: A002 -- http.server's signature
        pass


class FakeGitLabServer:
    """A GitLab REST stand-in on 127.0.0.1 for one test. `url` is its address (`https` with `tls=`)."""

    def __init__(self, *, tls=None):
        self.tls = tls                          # (certificate file, key file)
        self.seen = []
        self.errors = 0
        self._rules = []
        self._lock = threading.Lock()
        self._connections = set()
        self._server = self._thread = None
        self.port = None

    def on(self, method, path, status=200, body=None, *, headers=None, times=1, drop=False):
        """Answer `method path` (path without query) `times` times (None: always), in the order rules were added."""
        with self._lock:
            self._rules.append(Rule(method.upper(), path, status, body, dict(headers or {}), times, drop))
        return self

    @property
    def url(self):
        return f"{'https' if self.tls else 'http'}://127.0.0.1:{self.port}"

    @property
    def authority(self):
        return f'127.0.0.1:{self.port}'

    def requests_to(self, path):
        with self._lock:
            return [seen for seen in self.seen if seen.path == path]

    # -- running ------------------------------------------------------------------------------------------------

    def __enter__(self):
        self._server = _Server(('127.0.0.1', 0), _Handler)
        self._server.fake = self
        if self.tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*self.tls)
            self._server.ssl_context = context
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={'poll_interval': 0.05},
                                        name=f'intg03-fake-gitlab-{self.port}', daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        with self._lock:
            connections = list(self._connections)
        for connection in connections:
            _cut(connection)
        self._server.server_close()
        self._thread.join(10)

    def _opened(self, connection):
        with self._lock:
            self._connections.add(connection)

    def _closed(self, connection):
        with self._lock:
            self._connections.discard(connection)

    def _take(self, method, path):
        with self._lock:
            for rule in self._rules:
                if rule.method == method and rule.path == path and rule.times != 0:
                    if rule.times is not None:
                        rule.times -= 1
                    return rule
        return None

    def _serve(self, handler):
        method = handler.command
        target = handler.path
        if method == 'CONNECT':
            path, query = target, {}
        else:
            parts = urlsplit(target)
            path, query = parts.path, dict(parse_qsl(parts.query, keep_blank_values=True))
        length = int(handler.headers.get('Content-Length') or 0)
        body = handler.rfile.read(length) if length and method != 'CONNECT' else b''
        headers = {name.lower(): value for name, value in handler.headers.items()}
        with self._lock:
            self.seen.append(Seen(method, target, path, query, headers, body))
        rule = self._take(method, path)
        if rule is None:
            if method == 'CONNECT':
                return self._send(handler, 403, b'', {}, close=True)
            return self._send(handler, 404, json.dumps({'message': '404 Not Found'}).encode(),
                              {'Content-Type': 'application/json'})
        if rule.drop:
            handler.close_connection = True
            _cut(handler.connection)
            return None
        payload = rule.body
        rule_headers = dict(rule.headers)
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload).encode()
            rule_headers.setdefault('Content-Type', 'application/json')
        elif isinstance(payload, str):
            payload = payload.encode()
        elif payload is None:
            payload = b''
        return self._send(handler, rule.status, payload, rule_headers, close=method == 'CONNECT')

    @staticmethod
    def _send(handler, status, body, headers, *, close=False):
        try:
            handler.send_response(status)
            for name, value in headers.items():
                handler.send_header(name, value)
            handler.send_header('Content-Length', str(len(body)))
            if close:
                handler.send_header('Connection', 'close')
                handler.close_connection = True
            handler.end_headers()
            if handler.command != 'HEAD':
                handler.wfile.write(body)
        except OSError:
            handler.close_connection = True


def _cut(connection):
    try:
        connection.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
