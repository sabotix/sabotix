"""INT-03 test helper: a local feed service to test the download client against (plan, section 12; K24).

`FeedServer` serves the HTTP layout of docs/intel-feed-format.md, section 13, from memory, on 127.0.0.1 and a free
port, in a thread of its own. It checks the bearer key (401 otherwise), keeps a log of every request (`seen`: the path
under the feed's base, the request target as sent, the headers) and can be told to misbehave, per path and a number
of times: answer with a status and body (402 with its JSON, 503 with a Retry-After, a redirect), drop the connection
after some bytes of the body, ignore `Range`, wait before answering or between pieces of the body, or declare another
Content-Length. With `tls=` (from `make_certificates`) it speaks HTTPS.

As a context manager it stops serving, closes the connections it still holds, waits for its handler threads and joins
its own, so no test leaves a thread behind (conftest's LingeringThreadWarning). A wait inside a handler ends at once
when the server stops.

Nothing here reaches another host; the suite's conftest refuses any connection that is not to loopback.
"""
import ipaddress
import json
import re
import socket
import ssl
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

KEY = 'sfk_int03-test-key.AbC~+/='
PREFIX = '/feed/v1/'
VERDICT = {'status': 'inactive', 'reason': 'unpaid', 'since': '2026-09-01'}


@dataclass
class Seen:
    """One request as the server got it."""

    target: str             # the request target as sent: an absolute URL when it came through a proxy
    path: str | None        # under the feed's base path; None when outside it
    headers: dict           # lower-case names

    @property
    def proxied(self):
        return self.target.startswith(('http://', 'https://'))


@dataclass
class Rule:
    """How to answer a path, `times` times (None: every time). `status` answers with that status and `body` instead
    of the file; the rest change how the file itself is served."""

    path: str | None                    # None: every path
    times: int | None = 1
    status: int | None = None
    headers: dict = field(default_factory=dict)
    body: bytes = b''
    delay: float = 0                    # seconds before the status line
    drop_after: int | None = None       # body bytes sent before the connection is cut
    drip: tuple | None = None           # (bytes, seconds): the body in pieces with a pause between them
    content_length: int | None = None   # declared instead of the real length
    chunked: bool = False               # no Content-Length: the body in chunked transfer coding
    drop_terminator: bool = False       # with `chunked`: the whole body, then the connection is cut before the last chunk
    ignore_range: bool = False          # answer 200 with the whole file even to a Range request


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = True               # server_close() joins the handler threads
    ssl_context = None
    feed = None

    def get_request(self):
        connection, address = super().get_request()
        if self.ssl_context is not None:
            connection = self.ssl_context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False)
        return connection, address

    def handle_error(self, request, client_address):
        # A client that refuses the certificate, or that goes away while a handler writes, is part of what the tests
        # do; the default would print a traceback for each.
        self.feed.errors += 1


class _Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 10                        # a connection left idle this long is closed

    def setup(self):
        if isinstance(self.request, ssl.SSLSocket):
            self.request.settimeout(self.timeout)
            self.request.do_handshake()
        super().setup()
        self.server.feed._opened(self.connection)

    def finish(self):
        try:
            super().finish()
        finally:
            self.server.feed._closed(self.connection)

    def do_GET(self):                   # noqa: N802 -- http.server's name
        self.server.feed._serve(self)

    def log_message(self, format, *args):     # noqa: A002 -- http.server's signature
        pass


class FeedServer:
    """A feed service on 127.0.0.1 for one test. `url` is its base address (with `prefix`)."""

    def __init__(self, *, key=KEY, prefix=PREFIX, tls=None, range_support=True):
        self.key = key
        self.prefix = prefix
        self.tls = tls                  # (certificate file, key file)
        self.range_support = range_support
        self.files = {}
        self.seen = []
        self.errors = 0
        self._rules = []
        self._lock = threading.Lock()
        self._stopping = threading.Event()
        self._connections = set()
        self._server = self._thread = None

    # -- content ---------------------------------------------------------------------------------------------------

    def put(self, path, data):
        self.files[path] = bytes(data)

    def publish(self, builder, signer, *, latest=True, snapshot=None):
        """A package from `tests/intel_feed_support.FeedBuilder`: its manifest and signature under `latest/` and, for
        a snapshot (or with `snapshot=True`), under `snapshots/<sequence>/`; its blobs under `blobs/sha256/`.
        Returns (manifest bytes, signature bytes)."""
        manifest, signature = builder.signed(signer)
        prefixes = (['latest/'] if latest else []) + (
            [f'snapshots/{builder.sequence}/'] if (builder.kind == 'snapshot' if snapshot is None else snapshot)
            else [])
        for prefix in prefixes:
            self.put(prefix + 'manifest.json', manifest)
            self.put(prefix + 'manifest.json.minisig', signature)
        for digest, data in builder.blobs.items():
            self.put(f'blobs/sha256/{digest}', data)
        return manifest, signature

    def put_licence(self, data):
        self.put('licence', data)

    def blob_of(self, builder, logical_path):
        """The `blobs/sha256/<hex>` path of a file of `builder`'s manifest."""
        return 'blobs/sha256/' + next(entry['sha256'] for entry in builder.files if entry['path'] == logical_path)

    # -- misbehaviour -------------------------------------------------------------------------------------------

    def rule(self, path=None, **kwargs):
        with self._lock:
            self._rules.append(Rule(path, **kwargs))

    def answer(self, path, status, *, times=1, headers=None, body=b''):
        self.rule(path, times=times, status=status, headers=dict(headers or {}), body=body)

    def licence_inactive(self, *, verdict=None, path=None, times=None):
        """402 with the Worker's JSON body, for every path (or `path`), every time (or `times`)."""
        self.answer(path, 402, times=times, headers={'Content-Type': 'application/json'},
                    body=json.dumps(VERDICT if verdict is None else verdict).encode())

    def redirect(self, path, location, *, status=302, times=1, body=b''):
        self.answer(path, status, times=times, headers={'Location': location}, body=body)

    # -- what happened -------------------------------------------------------------------------------------------

    def paths(self):
        with self._lock:
            return [seen.path for seen in self.seen]

    def requests_for(self, path):
        with self._lock:
            return [seen for seen in self.seen if seen.path == path]

    @property
    def url(self):
        scheme = 'https' if self.tls else 'http'
        return f'{scheme}://127.0.0.1:{self.port}{self.prefix}'

    # -- running ------------------------------------------------------------------------------------------------

    def __enter__(self):
        self._server = _Server(('127.0.0.1', 0), _Handler)
        self._server.feed = self
        if self.tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*self.tls)
            self._server.ssl_context = context
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={'poll_interval': 0.05},
                                        name=f'int03-feed-server-{self.port}', daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stopping.set()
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

    def _take(self, path):
        with self._lock:
            for rule in self._rules:
                if rule.path in (None, path) and rule.times != 0:
                    if rule.times is not None:
                        rule.times -= 1
                    return rule
        return None

    def _relative(self, target):
        path = urlsplit(target).path if target.startswith(('http://', 'https://')) else target.split('?', 1)[0]
        return path[len(self.prefix):] if path.startswith(self.prefix) else None

    def _serve(self, handler):
        target = handler.path
        path = self._relative(target)
        headers = {name.lower(): value for name, value in handler.headers.items()}
        with self._lock:
            self.seen.append(Seen(target=target, path=path, headers=headers))
        if self.key is not None and headers.get('authorization') != f'Bearer {self.key}':
            return self._send(handler, 401, b'{"error": "unauthorized"}', {'Content-Type': 'application/json'})
        rule = self._take(path)
        if rule is not None and rule.delay and self._stopping.wait(rule.delay):
            return None
        if rule is not None and rule.status is not None:
            return self._send(handler, rule.status, rule.body, rule.headers)
        data = self.files.get(path)
        if data is None:
            return self._send(handler, 404, b'not found', {})
        status, start, extra = 200, 0, {}
        if self.range_support:
            extra['Accept-Ranges'] = 'bytes'
            match = re.match(r'^bytes=(\d+)-$', headers.get('range', ''))
            if match and not (rule is not None and rule.ignore_range):
                start = int(match.group(1))
                if start >= len(data):
                    return self._send(handler, 416, b'', {'Content-Range': f'bytes */{len(data)}'})
                status = 206
                extra['Content-Range'] = f'bytes {start}-{len(data) - 1}/{len(data)}'
        body = data[start:]
        handler.send_response(status)
        for name, value in extra.items():
            handler.send_header(name, value)
        if rule is not None and rule.chunked:
            handler.send_header('Transfer-Encoding', 'chunked')
            handler.end_headers()
            try:
                for offset in range(0, len(body), 4096):
                    piece = body[offset:offset + 4096]
                    handler.wfile.write(f'{len(piece):x}\r\n'.encode() + piece + b'\r\n')
                if rule.drop_terminator:
                    handler.wfile.flush()
                    handler.close_connection = True
                    _cut(handler.connection)
                else:
                    handler.wfile.write(b'0\r\n\r\n')
            except OSError:
                handler.close_connection = True
            return None
        declared = rule.content_length if rule is not None and rule.content_length is not None else len(body)
        handler.send_header('Content-Length', str(declared))
        handler.end_headers()
        if declared != len(body):
            handler.close_connection = True
        try:
            if rule is not None and rule.drop_after is not None:
                handler.wfile.write(body[:rule.drop_after])
                handler.wfile.flush()
                handler.close_connection = True
                _cut(handler.connection)
            elif rule is not None and rule.drip:
                size, pause = rule.drip
                for offset in range(0, len(body), size):
                    handler.wfile.write(body[offset:offset + size])
                    handler.wfile.flush()
                    if self._stopping.wait(pause):
                        handler.close_connection = True
                        break
            else:
                handler.wfile.write(body)
        except OSError:
            handler.close_connection = True         # the client went away (it refused the body, or gave up)
        return None

    @staticmethod
    def _send(handler, status, body, headers):
        try:
            handler.send_response(status)
            for name, value in headers.items():
                handler.send_header(name, value)
            handler.send_header('Content-Length', str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        except OSError:
            handler.close_connection = True


def _cut(connection):
    try:
        connection.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def free_port():
    """A loopback port nothing listens on (a connection to it is refused)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def make_certificates(directory):
    """A throwaway CA and a certificate for 127.0.0.1 it signed, as PEM files in `directory`.

    Returns (CA file, certificate file, key file): the first for REQUESTS_CA_BUNDLE, the other two for
    `FeedServer(tls=...)`. The extensions are the ones a strict verifier asks for (Python 3.13 turns
    VERIFY_X509_STRICT on in its default context).
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'INT-03 test CA')])
    usage = dict(content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False,
                 encipher_only=False, decipher_only=False)
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, **usage),
                         critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, '127.0.0.1')]))
        .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1')),
                                                    x509.DNSName('localhost')]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False, **usage),
                       critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256()))
    ca_file, certificate_file, key_file = (directory / 'ca.pem', directory / 'server.pem', directory / 'server.key')
    ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    certificate_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return str(ca_file), str(certificate_file), str(key_file)
