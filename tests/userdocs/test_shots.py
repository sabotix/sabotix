"""DOCS-INFRA-04: take the user guide's screenshots from the fictional seed (opt-in: `-m docs_shots`).

Resets this worker's schema, creates the app, seeds the fictional portfolio (tests/userdocs/seed.py), starts the app on
a free 127.0.0.1 port in a thread and has userdocs/tools/shoot.py take every shot of userdocs/shots.yml in both
languages and both themes. The images land in userdocs/content/<lang>/img (or `--shots-out`). `--shots-only NAME`
takes one shot, `--shots-browser chromium` uses Chromium where WebKit cannot be installed, `--shots-check` retakes into
a temporary folder and fails when an image has aged (more than 2 % of its pixels differ).

    poetry run python -m pytest tests/userdocs/test_shots.py -m docs_shots -s -q -p no:cacheprovider

On the test VM: `vm_pytest.sh <worktree> docs-shots tests/userdocs/test_shots.py -m docs_shots -s`, then fetch
userdocs/content/*/img (userdocs/README.md, "Screenshots").

Playwright is not a project dependency, so a machine without it fails here with that sentence; nothing skips to green.

The whole capture runs with `seed.capture_environment()`: the process environment is reduced to an allow-list while the
app is built, seeded and served and the browser is started, so a settings page shows the seed's values and never the
machine's (SITE_NAME, GITLAB_URL, KEYCLOAK_URL, ...). tests/test_review_userdocs_capture.py pins it.
"""
import importlib.util
import socket
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from tests import pg_support
from tests.userdocs import seed

pytestmark = pytest.mark.docs_shots

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / 'userdocs' / 'tools'


def _load_shoot():
    spec = importlib.util.spec_from_file_location('userdocs_shoot', TOOLS / 'shoot.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def test_capture(request):
    if importlib.util.find_spec('playwright') is None:
        pytest.fail('Playwright is not installed in this Python: pip install playwright; playwright install webkit '
                    '(userdocs/README.md, "Screenshots").')
    # The machine's environment stays out of every page the capture photographs: the app is built, seeded, served and
    # photographed with an allow-list of variables only (seed.CAPTURE_ENV_KEEP and CAPTURE_ENV_PINS).
    with seed.capture_environment():
        _capture(request)


def _capture(request):
    shoot = _load_shoot()
    options = request.config
    out = Path(options.getoption('--shots-out') or shoot.DEFAULT_OUT)
    only = options.getoption('--shots-only')
    definitions = options.getoption('--shots-file') or shoot.DEFAULT_SHOTS
    browser = options.getoption('--shots-browser')
    checking = options.getoption('--shots-check')

    pg_support.reset_schema()
    from app import create_app
    app = create_app()
    app.config['WTF_CSRF_ENABLED'] = True
    app.debug = True                                       # the sign-in wrapper only answers in debug mode
    seed.install_sign_in(app)
    restore_scope_preview = seed.install_scope_preview()
    counts = seed.seed(app)
    print(f'seed: {counts}')

    from werkzeug.serving import make_server
    port = _free_port()
    server = make_server('127.0.0.1', port, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, name='docs-shots-server', daemon=True)
    thread.start()
    try:
        work = shoot.planned(shoot.load_shots(definitions), only=only)
        base = shoot.check_base(f'http://127.0.0.1:{port}')
        if checking:
            with tempfile.TemporaryDirectory(prefix='shoot-check-') as fresh:
                _, failures = shoot.capture(base, work, fresh, browser, quiet=True)
                aged = shoot.compare(work, fresh, out)
            assert not failures, failures
            assert not aged, aged
            return
        taken, failures = shoot.capture(base, work, out, browser)
    finally:
        restore_scope_preview()
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)
    total = sum(path.stat().st_size for path in taken)
    print(f'capture: {len(taken)} file(s), {total / 1024 / 1024:.2f} MB, browser {browser}, into {out}')
    assert not failures, failures
    assert len(taken) == len(work)
