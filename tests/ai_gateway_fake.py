"""INT-06 part G test helper: a local fake of the AI gateway (docs/ai-gateway-protocol.md) to test the client and the
provider against. No real address is used anywhere: it listens on 127.0.0.1 and a free port, in a thread of its own.

`FakeGateway` answers `POST /ai/v1/chat/completions` and `GET /ai/v1/usage` from a queue of scripted answers (`script`),
and a default good answer when the queue is empty. It checks the bearer key (401 otherwise) and keeps every request it
got in `seen` (method, path, headers with lower-case names, the body as bytes). As a context manager it stops serving
and joins its thread, so no test leaves one behind (conftest's LingeringThreadWarning).

Fake credentials only: the key below has the placeholder shape the repository allows (letters, then at least eight x).
"""
import json
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = 'sfk_fakexxxxxxxx'
INSTALLATION_ID = '00000000-0000-4000-8000-000000000001'

VERDICT = {
    'verdict': 'confirmed',
    'assessment': 'valid_finding',
    'confidence': 0.9,
    'evidence_quality': 'corroborated',
    'reason_code': 'valid_affected_component',
    'evidence': [{'claim': 'The finding remains exploitable.', 'source': 'review context'}],
    'missing_evidence': [],
    'reasoning': 'The code path is reachable.',
}


@dataclass
class Seen:
    method: str
    path: str
    headers: dict
    body: bytes

    def json(self):
        return json.loads(self.body.decode('utf-8'))


@dataclass
class Answer:
    """One scripted answer: a status, a JSON body (or raw bytes) and extra headers."""
    status: int = 200
    body: object = None
    headers: dict = field(default_factory=dict)
    raw: bytes | None = None


def completion(content=None, *, model='example-vendor/model-a', total_tokens=321, headers=None):
    """A good chat completion answer; `content` is the model's text (the verdict JSON by default)."""
    text = content if content is not None else json.dumps(VERDICT)
    return Answer(200, {'model': model, 'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': text},
                                                     'finish_reason': 'stop'}],
                        'usage': {'prompt_tokens': 100, 'completion_tokens': 221, 'total_tokens': total_tokens}},
                  dict({'X-Request-Id': 'gw_0123456789ab', 'X-Secops-AI-Used': '5', 'X-Secops-AI-Limit': '100',
                        'X-Secops-AI-Period': 'month', 'X-Secops-AI-Resets-At': '2099-01-01T00:00:00Z'},
                       **(headers or {})))


def error(status, code, *, headers=None, **fields):
    """The gateway's error envelope."""
    return Answer(status, {'error': dict({'code': code, 'message': 'text that must never be kept',
                                          'request_id': 'gw_0123456789ab'}, **fields)}, headers or {})


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = True
    gateway = None

    def handle_error(self, request, client_address):
        pass


class _Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 10

    def _handle(self):
        length = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(length) if length else b''
        self.server.gateway._serve(self, body)

    do_GET = do_POST = _handle      # noqa: N815 -- http.server's names

    def log_message(self, format, *args):     # noqa: A002 -- http.server's signature
        pass


class FakeGateway:
    """The fake gateway for one test. `url` is the feed address the application would be configured with (the
    gateway is on the feed's host, so only the origin matters)."""

    def __init__(self, *, key=KEY):
        self.key = key
        self.seen = []
        self.queue = []
        self.default_usage = Answer(200, {'used': 5, 'limit': 100, 'period': 'month',
                                          'resets_at': '2099-01-01T00:00:00Z', 'state': 'active',
                                          'tokens_month': 1234})
        self._lock = threading.Lock()
        self._server = self._thread = None

    def script(self, *answers):
        """Answers for the next requests, in order; after them the default good answer."""
        with self._lock:
            self.queue.extend(answers)
        return self

    @property
    def url(self):
        return f'http://127.0.0.1:{self._server.server_address[1]}/feed/v1/'

    @property
    def chats(self):
        return [s for s in self.seen if s.method == 'POST']

    def __enter__(self):
        self._server = _Server(('127.0.0.1', 0), _Handler)
        self._server.gateway = self
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={'poll_interval': 0.05},
                                        name='fake-ai-gateway', daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def _serve(self, handler, body):
        with self._lock:
            self.seen.append(Seen(handler.command, handler.path, {k.lower(): v for k, v in handler.headers.items()}, body))
            scripted = self.queue.pop(0) if self.queue else None
        if handler.headers.get('Authorization') != f'Bearer {self.key}':
            answer = error(401, 'key_rejected')
        elif scripted is not None:
            answer = scripted
        elif handler.command == 'GET' and handler.path.endswith('/usage'):
            answer = self.default_usage
        else:
            answer = completion()
        payload = answer.raw if answer.raw is not None else (
            json.dumps(answer.body).encode('utf-8') if answer.body is not None else b'')
        handler.send_response(answer.status)
        handler.send_header('Content-Type', 'application/json')
        handler.send_header('Content-Length', str(len(payload)))
        for name, value in answer.headers.items():
            handler.send_header(name, value)
        handler.end_headers()
        handler.wfile.write(payload)
