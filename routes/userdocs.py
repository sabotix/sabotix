"""The user guide, served behind sign-in (DOCS-INFRA-01, docs-00 K2).

The guide is a static site built from `userdocs/` when the image is built (`mkdocs build`, two languages) and copied
to `userdocs/site/{en,tr}` with the offline zip next to them (`userdocs/tools/pack_offline.py`). This blueprint only
hands those files out: no template is rendered from them and nothing in them is changed, so the What's new window and
page hints never reach them (both skip a file response, `direct_passthrough`; tests pin it).

- `GET /docs/` sends the reader to their language (`/docs/tr/` for a Turkish locale, `/docs/en/` otherwise).
- `GET /docs/<lang>/<path>` serves a file of that language's site. The path is joined with `werkzeug.security.safe_join`,
  so `..` and absolute paths are a 404, and a symbolic link that leads out of the site is a 404 too (the real path
  must stay under the site's). A path without an extension is sent on to the page it names
  (`<path>.html` or `<path>/index.html`) by a redirect, so the page's relative links resolve.
- `GET /docs/offline.zip` downloads the whole guide for reading without the dashboard.
- A site that was not built (a checkout run from source) answers with a short page that says so, not an error.

Content-Security-Policy (the dashboard's other pages send none yet): every file here gets one that allows nothing from
another host. A page's own inline scripts (Material's palette and tab restore, a few lines each) are allowed by their
SHA-256 hashes, read from the file being served, so `'unsafe-inline'` is not needed for scripts. Styles keep
`'unsafe-inline'`: Mermaid writes a `<style>` element into every diagram it draws.
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import threading
from pathlib import Path

from flask import Blueprint, abort, current_app, redirect, render_template, send_from_directory, url_for
from flask_login import login_required
from werkzeug.security import safe_join

userdocs_bp = Blueprint('userdocs', __name__, url_prefix='/docs')

LANGUAGES = ('en', 'tr')
ZIP_NAME = 'offline.zip'
CACHE_CONTROL = 'private, max-age=300'

# Everything from this origin, nothing from anywhere else. `data:` for the images and fonts Material inlines in CSS.
_CSP_BASE = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; "
             "connect-src 'self'; worker-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'self'; "
             "form-action 'self'; frame-ancestors 'self'")
CSP_FILE = f"{_CSP_BASE}; script-src 'self'"

_INLINE_SCRIPT = re.compile(rb'<script(?P<attrs>[^>]*)>(?P<body>.*?)</script\s*>', re.IGNORECASE | re.DOTALL)
_SRC_ATTR = re.compile(rb'\ssrc\s*=', re.IGNORECASE)
_TYPE_ATTR = re.compile(rb'\stype\s*=\s*["\']?([^"\'\s>]+)', re.IGNORECASE)
_JS_TYPES = {b'', b'text/javascript', b'application/javascript', b'module'}

_csp_cache: dict[tuple[str, int, int], str] = {}
_csp_lock = threading.Lock()


def site_dir() -> Path:
    """The built site: `USERDOCS_SITE_DIR` when configured (tests), else `userdocs/site` under the app root."""
    configured = current_app.config.get('USERDOCS_SITE_DIR')
    return Path(configured) if configured else Path(current_app.root_path) / 'userdocs' / 'site'


def reader_language() -> str:
    """`tr` for a Turkish locale, `en` for everyone else (the same rule as /help/api/v3)."""
    try:
        from flask_babel import get_locale
        locale = get_locale()
        language = str(locale).split('_')[0] if locale else 'en'
    except Exception:
        language = 'en'
    return language if language in LANGUAGES else 'en'


def _built(lang: str) -> bool:
    return (site_dir() / lang / 'index.html').is_file()


def _missing():
    return render_template('userdocs_missing.html')


def inline_script_hashes(html: bytes) -> list[str]:
    """The CSP source of every inline script in `html` that a browser would run (JSON data blocks are not run)."""
    sources = []
    for match in _INLINE_SCRIPT.finditer(html):
        attrs = match.group('attrs')
        if _SRC_ATTR.search(attrs):
            continue
        kind = _TYPE_ATTR.search(attrs)
        if kind and kind.group(1).lower() not in _JS_TYPES:
            continue
        digest = base64.b64encode(hashlib.sha256(match.group('body')).digest()).decode('ascii')
        source = f"'sha256-{digest}'"
        if source not in sources:
            sources.append(source)
    return sources


def csp_for(path: Path) -> str:
    """The policy for one file: an HTML page's own inline scripts by hash, `script-src 'self'` otherwise."""
    if path.suffix.lower() not in ('.html', '.htm'):
        return CSP_FILE
    stat = path.stat()
    key = (str(path), stat.st_mtime_ns, stat.st_size)
    with _csp_lock:
        cached = _csp_cache.get(key)
    if cached is not None:
        return cached
    hashes = inline_script_hashes(path.read_bytes())
    policy = f"{_CSP_BASE}; script-src 'self'{''.join(' ' + h for h in hashes)}"
    with _csp_lock:
        if len(_csp_cache) > 2048:
            _csp_cache.clear()
        _csp_cache[key] = policy
    return policy


def _send(directory: Path, relative: str, **kwargs):
    response = send_from_directory(directory, relative, **kwargs)
    response.headers['Cache-Control'] = CACHE_CONTROL
    response.headers['Content-Security-Policy'] = csp_for(Path(safe_join(str(directory), relative)))
    return response


def _existing_file(root: Path, relative: str) -> str | None:
    """``relative`` when it names a regular file that really lies under ``root``. ``safe_join`` does not resolve
    symbolic links, so a link inside the site (a file, or a directory on the way) is followed here and refused when it
    leads out of the site: the guide is copied into the image with its links kept, and a link must not become a read of
    any file the application can read (F6)."""
    joined = safe_join(str(root), relative)
    if not joined or not os.path.isfile(joined):
        return None
    real_root = os.path.realpath(root)
    real = os.path.realpath(joined)
    if os.path.commonpath([real_root, real]) != real_root:
        return None
    return relative


@userdocs_bp.route('/', methods=['GET'])
@login_required
def home():
    lang = reader_language()
    if not _built(lang):
        return _missing()
    return redirect(url_for('userdocs.page', lang=lang))


@userdocs_bp.route('/offline.zip', methods=['GET'])
@login_required
def offline_zip():
    root = site_dir()
    if _existing_file(root, ZIP_NAME) is None:
        abort(404)
    from utils.helpers import get_app_version
    return _send(root, ZIP_NAME, mimetype='application/zip', as_attachment=True,
                 download_name=f'user-guide-{get_app_version()}.zip')


@userdocs_bp.route('/<lang>/', defaults={'path': ''}, methods=['GET'])
@userdocs_bp.route('/<lang>/<path:path>', methods=['GET'])
@login_required
def page(lang, path):
    if lang not in LANGUAGES:
        abort(404)
    if not _built(lang):
        return _missing()
    root = site_dir() / lang
    if not path or path.endswith('/'):
        relative = _existing_file(root, f'{path}index.html')
        if relative is None:
            abort(404)
        return _send(root, relative)
    if _existing_file(root, path):
        return _send(root, path)
    if not Path(path).suffix:
        # The offline build writes `<page>.html`; a link or bookmark without the extension is sent there, so that
        # the page's relative links resolve from its real address.
        for candidate in (f'{path}.html', f'{path}/index.html'):
            if _existing_file(root, candidate):
                return redirect(url_for('userdocs.page', lang=lang, path=candidate))
    abort(404)
