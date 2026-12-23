#!/usr/bin/env python3
"""Test equipment of scripts/compose_acceptance.py (`--with-dast`): a tiny web application for ZAP to scan, for one run.

Not part of the product: no image, no Compose file and no route of the product refers to it. The acceptance script copies
this file into a container it starts from the installation's own scan runner image (for its `python3`), attaches that
container to the installation's `runner` network under the name TARGET_HOST, and removes it again before `down`. It
listens on plain http, TARGET_PORT, on that network only (no published port). Standard library only; Python 3.11 and
newer.

What it serves: a handful of pages that link to each other (so ZAP's spider finds them), one form, one script and one
style sheet. It sends no anti-clickjacking header, no `X-Content-Type-Options`, no `Content-Security-Policy`, a
`Server` and an `X-Powered-By` header that name versions, and a session cookie without `HttpOnly` and `SameSite`: what
ZAP's passive rules report in a baseline scan. Nothing it serves links to another host, so a crawl from it stays on it.
Nothing is stored: a posted form is read (at most MAX_BODY_BYTES) and answered with the same page. With TARGET_API=1 in
its environment (the RUNNER-01 cluster acceptance; the Compose acceptance does not set it) it also serves a small OpenAPI
document and its API (API_PAGES), for an API scan.

Log lines on standard output (read by the acceptance script with `docker logs`): one `TARGET-READY {json}` line when it
serves (host, port, the paths it serves), then one `REQUEST <method> <path or "other"> <status>` line per request (no
query string, no header, no body).
"""
import http.server
import json
import os
import signal
import sys

TARGET_HOST = 'shop.dast-acceptance.test'
TARGET_PORT = 8080
READY_PREFIX = 'TARGET-READY '
REQUEST_PREFIX = 'REQUEST '
MAX_BODY_BYTES = 64 * 1024
#: Versions in headers, as an old framework sends them (ZAP's rules 10036 and 10037 report them). Made up.
SERVER_HEADER = 'AcceptanceShop/0.9 (made-up)'
POWERED_BY = 'AcceptanceFramework 1.2.3'


def _page(title, body):
    return f'''<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>{title}</title>
<link rel="stylesheet" href="/static/site.css"><script src="/static/app.js"></script></head>
<body>
<nav><a href="/">Home</a> | <a href="/products">Products</a> | <a href="/products/1">Product 1</a> |
<a href="/about">About</a> | <a href="/contact">Contact</a></nav>
<!-- TODO: remove the debug user before the release -->
<h1>{title}</h1>
{body}
</body>
</html>
'''


PAGES = {
    '/': ('text/html; charset=utf-8', _page('Acceptance shop', '<p>A test page for a scanner. Nothing here is real.</p>')),
    '/products': ('text/html; charset=utf-8', _page('Products', '<ul><li><a href="/products/1">Product 1</a></li>'
                                                                '<li><a href="/products/2">Product 2</a></li></ul>')),
    '/products/1': ('text/html; charset=utf-8', _page('Product 1', '<p>The first product.</p>')),
    '/products/2': ('text/html; charset=utf-8', _page('Product 2', '<p>The second product.</p>')),
    '/about': ('text/html; charset=utf-8', _page('About', '<p>About this test page.</p>')),
    '/contact': ('text/html; charset=utf-8', _page('Contact', '<form method="post" action="/contact">'
                                                              '<input type="text" name="name">'
                                                              '<input type="email" name="email">'
                                                              '<textarea name="message"></textarea>'
                                                              '<input type="submit" value="Send"></form>')),
    '/static/app.js': ('application/javascript', 'document.documentElement.dataset.ready = "1";\n'),
    '/static/site.css': ('text/css', 'body { font-family: sans-serif; }\n'),
    '/robots.txt': ('text/plain; charset=utf-8', 'User-agent: *\nAllow: /\n'),
}

#: Opt-in (RUNNER-01 cluster acceptance of DAST API scans): with API_ENV set to `1` the server also serves an OpenAPI
#: 3.0 document at API_DOCUMENT_PATH and the read operations it describes, and answers its one write (POST /api/items)
#: with 201. No page links to them, so a baseline crawl is the same as without; unset (the Compose acceptance), the
#: server is exactly as before.
API_ENV = 'TARGET_API'
API_DOCUMENT_PATH = '/openapi.json'
API_DOCUMENT = {
    'openapi': '3.0.3',
    'info': {'title': 'Acceptance shop API (made up)', 'version': '1.0.0'},
    'paths': {
        '/api/items': {
            'get': {'operationId': 'listItems', 'responses': {'200': {'description': 'The items.'}}},
            'post': {'operationId': 'createItem',
                     'requestBody': {'content': {'application/json': {'schema': {
                         'type': 'object', 'properties': {'name': {'type': 'string'}}}}}},
                     'responses': {'201': {'description': 'Created (nothing is stored).'}}},
        },
        '/api/items/{id}': {
            'get': {'operationId': 'getItem',
                    'parameters': [{'name': 'id', 'in': 'path', 'required': True,
                                    'schema': {'type': 'integer', 'example': 1}}],
                    'responses': {'200': {'description': 'One item.'}, '404': {'description': 'No such item.'}}},
        },
    },
}
API_PAGES = {
    API_DOCUMENT_PATH: ('application/json', json.dumps(API_DOCUMENT, indent=1) + '\n'),
    '/api/items': ('application/json', json.dumps([{'id': 1, 'name': 'Product 1'}, {'id': 2, 'name': 'Product 2'}])),
    '/api/items/1': ('application/json', json.dumps({'id': 1, 'name': 'Product 1'})),
    '/api/items/2': ('application/json', json.dumps({'id': 2, 'name': 'Product 2'})),
}
API_WRITE_PATH = '/api/items'
#: What this run serves: PAGES, plus API_PAGES when API_ENV is `1` (main).
SERVED = dict(PAGES)


def request_path(raw_path):
    """The path without its query string, or `other` for a path this server does not serve (so the log names only
    known paths)."""
    path = (raw_path or '').split('?', 1)[0].split('#', 1)[0] or '/'
    return path if path in SERVED else 'other'


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def version_string(self):
        return SERVER_HEADER

    def log_message(self, *args):          # the REQUEST lines are the log
        pass

    def _answer(self, status, content_type, body, head=False):
        data = body.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('X-Powered-By', POWERED_BY)
        if content_type.startswith('text/html'):
            self.send_header('Set-Cookie', 'session=acceptance-session; Path=/')
        self.end_headers()
        if not head:
            self.wfile.write(data)
        print(f'{REQUEST_PREFIX}{self.command} {request_path(self.path)} {status}', flush=True)

    def _serve(self, head=False):
        path = request_path(self.path)
        if path == 'other':
            self._answer(404, 'text/html; charset=utf-8', _page('Not found', '<p>No such page.</p>'), head)
            return
        content_type, body = SERVED[path]
        self._answer(200, content_type, body, head)

    def do_GET(self):                       # noqa: N802 (BaseHTTPRequestHandler's names)
        self._serve()

    def do_HEAD(self):                      # noqa: N802
        self._serve(head=True)

    def do_POST(self):                      # noqa: N802
        try:
            length = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            length = 0
        if length > 0:
            self.rfile.read(min(length, MAX_BODY_BYTES))
        if length > MAX_BODY_BYTES:
            self.close_connection = True
        if request_path(self.path) == '/contact':
            self._serve()
        elif API_WRITE_PATH in SERVED and request_path(self.path) == API_WRITE_PATH:
            self._answer(201, 'application/json', json.dumps({'id': 3, 'name': 'not stored'}))
        else:
            self._answer(405, 'text/plain; charset=utf-8', 'Method not allowed.\n')

    def _refuse(self):
        self._answer(405, 'text/plain; charset=utf-8', 'Method not allowed.\n')

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = _refuse


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True


def main(environ=None):
    environ = os.environ if environ is None else environ
    if environ.get(API_ENV) == '1':
        SERVED.update(API_PAGES)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    server = Server(('0.0.0.0', TARGET_PORT), Handler)
    print(READY_PREFIX + json.dumps({'host': TARGET_HOST, 'port': TARGET_PORT, 'paths': sorted(SERVED)}), flush=True)
    server.serve_forever()
    return 0


if __name__ == '__main__':
    sys.exit(main())
