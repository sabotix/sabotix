"""AIR-01 part 2: a new way out cannot be added without appearing on Settings > Connected features.

The drift this stops happened twice: migrations 067 and 100 turned outbound paths on by default, and ADV-13's
package content check reached public registries without entering INT-01's inventory.

- Every outbound client call in `app.py`, `routes/`, `services/` and `utils/` (requests, urllib's urlopen, smtplib,
  a raw socket, Flask-Mail's Mail, an Authlib client registration) is made inside a function some registry entry
  names in `callers`.
- Every `caller` a registry entry names still exists and still makes such a call, so the list does not rot either.
- Every scanner with a runner adapter has its data source in the registry, since the runner's downloads are not in
  the application's code.
"""
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = ('app.py', 'routes', 'services', 'utils')

REQUESTS_CALLS = {'get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request', 'Session'}

#: Scanner -> the registry entries for what the runner downloads when it runs that scanner.
RUNNER_DATA = {
    'Trivy': ('trivy_db', 'runner_data_cache'),
    'Semgrep': ('semgrep_rules',),
    'OSV-Scanner': ('osv_scanner_db', 'runner_data_cache'),
    'Syft': (),                                      # reads the checked-out source only
    'Dependency-Check': ('nvd',),
    'Trivy Image': ('container_images', 'trivy_db'),
    'Gitleaks': (),                                  # reads the checked-out source only
    'Grype': ('grype_db', 'runner_data_cache'),      # MS-GRYPE-01: its vulnerability database, from grype.anchore.io;
                                                     # RUNNER-01 2.4: the Compose runner's own refresh of it
    'ZAP': ('zap_addons',),                          # DAST-20-B: ZAP's add-on update and the saved DAST targets
}


def _outbound_kind(call):
    func = call.func
    if isinstance(func, ast.Attribute):
        base = func.value
        base_name = base.id if isinstance(base, ast.Name) else getattr(base, 'attr', None)
        if base_name == 'requests' and func.attr in REQUESTS_CALLS:
            return f'requests.{func.attr}'
        if func.attr == 'urlopen':
            return 'urlopen'
        if base_name == 'smtplib' and func.attr.startswith('SMTP'):
            return 'smtplib'
        if base_name == 'socket' and func.attr in ('socket', 'create_connection'):
            return 'socket'
        if base_name == 'oauth' and func.attr == 'register':
            return 'authlib'
    if isinstance(func, ast.Name) and func.id in ('Mail', 'urlopen', 'create_connection'):
        return func.id
    return None


def _files(root):
    for source in SOURCES:
        path = root / source
        yield from ([path] if path.is_file() else sorted(path.rglob('*.py')))


def outbound_call_sites(root=ROOT):
    """{"file.py:Class.function": {kinds}} for every outbound client call; "<module>" for a module-level one."""
    found = {}
    for path in _files(root):
        rel = path.relative_to(root).as_posix()
        tree = ast.parse(path.read_text(encoding='utf-8'))
        stack = []

        class Visitor(ast.NodeVisitor):
            def _scope(self, node):
                stack.append(node.name)
                self.generic_visit(node)
                stack.pop()

            visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = _scope

            def visit_Call(self, node):
                kind = _outbound_kind(node)
                if kind:
                    found.setdefault(f"{rel}:{'.'.join(stack) or '<module>'}", set()).add(kind)
                self.generic_visit(node)

        Visitor().visit(tree)
    return found


def _registered_callers():
    from services.outbound_registry import PATHS
    return {caller for path in PATHS for caller in path.callers}


def test_every_outbound_call_is_in_the_registry():
    unlisted = sorted(set(outbound_call_sites()) - _registered_callers())
    assert unlisted == [], ('an outbound call outside services/outbound_registry.py; add a PATHS entry (or its '
                            'function to an entry\'s callers) so Settings > Connected features shows it', unlisted)


def test_every_registered_caller_still_calls_out():
    stale = sorted(_registered_callers() - set(outbound_call_sites()))
    assert stale == []


def test_every_runner_scanner_has_its_data_source_listed():
    from services.outbound_registry import BY_KEY
    from services.setting_registry import RUNNER_SCANNERS
    assert set(RUNNER_SCANNERS) == set(RUNNER_DATA), 'a scanner was added or removed: say what it downloads'
    for scanner, keys in RUNNER_DATA.items():
        for key in keys:
            assert key in BY_KEY and BY_KEY[key].runner, (scanner, key)


def test_the_check_finds_each_kind_of_call(tmp_path, monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], 'SOURCES', ('services',))
    (tmp_path / 'services').mkdir()
    (tmp_path / 'services' / 'x.py').write_text(
        "import requests, smtplib, socket, urllib.request\n"
        "from flask_mail import Mail\n"
        "def a():\n    requests.get('https://example.com')\n"
        "class C:\n    def b(self):\n        urllib.request.urlopen('https://example.com')\n"
        "def c():\n    smtplib.SMTP('mail', 25)\n"
        "def d():\n    socket.socket()\n"
        "def e(app):\n    Mail(app)\n"
        "def f():\n    return 'requests.get(url)'\n")
    assert sorted(outbound_call_sites(tmp_path)) == [
        'services/x.py:C.b', 'services/x.py:a', 'services/x.py:c', 'services/x.py:d', 'services/x.py:e']
