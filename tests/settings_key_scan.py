"""SET-04: which configuration keys does the running application read?

A static scan: the source is parsed, nothing is imported or executed. It covers `app.py`, `routes/`, `services/`,
`models/` and `utils/` -- the running application. Tests, scripts, tools and the scan runner's own image are not the
application, and the body of a migration (`_migrate_*`) is skipped: it reads the environment once, to seed a row.

What counts as a read of a key (each form is pinned by a fixture in tests/test_set_04_settings_key_guard.py):

- settings: `.get`, `.get_bool`, `.get_list` on a SettingsService. A receiver is `SettingsService(...)`,
  `<app>.config['SETTINGS_SERVICE']` / `.config.get('SETTINGS_SERVICE')`, a name assigned from one of those (through
  `or` and `if ... else`), `self.<attr>` assigned from one, a call of a function that returns one, a parameter named
  `settings` or `settings_service`, or a parameter of a function (or a class's `__init__`) that some call hands one.
  SettingsService's own methods are the plumbing and are not scanned.
- env: `os.environ.get/pop`, `os.getenv`, `os.environ[...]`, `'KEY' in os.environ`, `environ`/`getenv` imported from
  os, and a *mapping* passed on (`engine_options(os.environ)`: its parameter is then read as the environment).
- database: `SystemSetting.query.get(K)`, `<session>.get(SystemSetting, K)`, `.filter_by(key=K)`,
  `SystemSetting.key == K`, `.in_((...))`, `.like('PREFIX_%')` (read as the pattern `PREFIX_{}`), and SQL text that
  names a key.
- writes: `.set` / `.delete` on a SettingsService and `SystemSetting(key=K)`. A key the code writes is a key it owns,
  even when the read is in a form this scan does not know.
- wrappers: a function whose parameter reaches the key of any read above (`_get(key)` -> `settings.get(key)`) is a
  reader itself, and its call sites supply the keys. A method is matched by name on any receiver, but only for
  upper-case key-shaped arguments, because `x._get('source')` elsewhere is a different function.
- tables: `enabled_by='KEY'` and `settings_keys = (...)` name the keys a generic reader (`switches_on(keys)`) looks up.
- keys come from string literals, module and class constants (also imported ones), local names (every assignment
  counts), loop variables over literal tuples, dicts and lists built with `append`/`extend`, the return of a helper,
  `+`, `%`, `.format` and f-strings. A dynamic key with enough literal text (`CLONE_TOKEN_PROJECT_{}`) is a *pattern*;
  one with none is *unresolved* and has to be acknowledged by name.

Not read as keys on purpose: `app.config[...]` is a carrier, not a source (what it carries came from one of the reads
above: `app.config['GITLAB_URL'] = os.environ.get('GITLAB_URL')` is caught at the `os.environ` call), and Jinja
templates (they read the same carriers).
"""
from __future__ import annotations

import ast
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_ROOTS = ('app.py', 'routes', 'services', 'models', 'utils')
#: The other top-level places that hold Python, and why none of them is scanned. A test fails on a place in neither
#: list, so a new package cannot slip out of the scan by sitting outside the roots.
NOT_APPLICATION = {
    'tests': 'the test suite; a test that needs an environment variable sets it itself',
    'scripts': 'operator and build scripts: they run beside the application, never inside it',
    'tools': 'one-off maintenance scripts',
    'scan-runner': "the runner image's own code: its environment is what the application puts into the Job",
    'scan-build-sandbox': "the build sandbox image's entry point (MS-07): its environment is what the application puts into the Job",
    'migrations_archive': 'retired migration modules',
}

#: Every public SettingsService method, by what it does with a key. A test compares this with the class itself, so a
#: new method cannot be added without telling this scan about it.
#: SEC-24: `get_secret` (`get()`, strict about a sealed value that does not open) and `secret_state` (whether a key is
#: set, without its value) take a key as `get()` does.
SETTINGS_READ_METHODS = frozenset({'get', 'get_bool', 'get_list', 'get_many', 'get_strict', 'get_secret',
                                   'secret_state'})
SETTINGS_WRITE_METHODS = frozenset({'set', 'delete', 'stage', 'stage_delete'})
#: `note_table_presence` (OSS-01 G12) takes no key: it asks at boot whether the settings table exists.
SETTINGS_OTHER_METHODS = frozenset({'get_all', 'note_table_presence'})

SETTINGS_PARAM_NAMES = frozenset({'settings', 'settings_service'})
#: Tables that name the keys a generic reader will look up: `Hint(enabled_by='KEY')`, `settings_keys = (...)`. The
#: generic reader (`switches_on(keys)`) has no literal key of its own, so the table is where the key is seen.
DECLARATION_KEYWORDS = frozenset({'enabled_by'})
DECLARATION_ATTRIBUTES = frozenset({'settings_keys'})
#: Method names never matched by name on an unknown receiver (`dict.get`, `session.delete`, the SettingsService's own).
NOT_MATCHED_BY_NAME = frozenset({'pop', 'add', 'update', 'read', 'write', 'items', 'keys', 'values'}
                                | SETTINGS_READ_METHODS | SETTINGS_WRITE_METHODS)
KEY_SHAPE = re.compile(r'[A-Z][A-Z0-9_{}]{2,}')
SQL_SHAPE = re.compile(r'\b(select\b.+?\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b', re.I | re.S)
#: A dynamic key must keep at least this much literal text to be named as a pattern; less is unresolved.
MIN_PATTERN_LITERAL = 6
MIGRATIONS = 'services/migration_service.py'

FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)
SCOPE_TYPES = FUNC_TYPES + (ast.Lambda,)
ENV_GETTERS = frozenset({'os.environ.get', 'os.environ.pop', 'os.getenv'})


@dataclass(frozen=True)
class Access:
    kind: str                # 'settings' | 'env' | 'db' | 'write'
    keys: tuple              # resolved keys and patterns ('CLONE_TOKEN_PROJECT_{}'); empty when unresolved
    path: str
    line: int
    function: str            # qualified name of the enclosing function, '<module>' at module level
    via: str = ''            # the wrapper that was called, when the read goes through one
    reason: str = ''         # why the key could not be named (unresolved only)
    by_name: bool = False    # the wrapper was matched by its method name on another object

    @property
    def where(self):
        return f'{self.path}:{self.line}'


def dotted(node):
    """`a.b.c` for a Name/Attribute chain, else None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return '.'.join(reversed(parts))
    return None


def const_str(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def is_pattern(template):
    return '{}' in template


def scope_of(node):
    while hasattr(node, '_parent'):
        node = node._parent
        if isinstance(node, SCOPE_TYPES):
            return node
    return None


def function_of(node):
    while hasattr(node, '_parent'):
        node = node._parent
        if isinstance(node, FUNC_TYPES):
            return node
    return None


def qualname(node):
    parts = []
    while node is not None:
        if isinstance(node, FUNC_TYPES + (ast.ClassDef,)):
            parts.append(node.name)
        node = getattr(node, '_parent', None)
    return '.'.join(reversed(parts)) or '<module>'


def positional_params(func):
    return [a.arg for a in func.args.posonlyargs + func.args.args]


def call_params(func):
    """The parameters a caller fills in: without self/cls, positional and keyword-only."""
    params = positional_params(func)
    if params and params[0] in ('self', 'cls'):
        params = params[1:]
    return params + [a.arg for a in func.args.kwonlyargs]


class Module:
    """One parsed file and the small indexes the scan needs."""

    def __init__(self, rel, source):
        self.rel = rel
        self.tree = ast.parse(source, rel)
        self.nodes = list(ast.walk(self.tree))
        for parent in self.nodes:
            for child in ast.iter_child_nodes(parent):
                child._parent = parent
        self.assigns = defaultdict(lambda: defaultdict(list))   # scope -> name -> [value nodes]
        self.params = {}                                        # function/lambda -> every parameter name
        self.consts = {}                                        # module- and class-level NAME = 'text'
        self.seqs = {}                                          # NAME -> literal tuple/list/set/dict node
        self.imports = {}                                       # alias -> (module path, imported name | None)
        self.funcs = defaultdict(list)                          # function name -> [def nodes]
        self.classes = defaultdict(list)                        # class name -> [class nodes]
        self.returns = defaultdict(list)                        # def node -> [return value nodes]
        self.calls = []
        self.additions = defaultdict(list)                      # (scope, list name) -> [(append|extend, argument)]
        self.settings_attrs = set()                             # self.<attr> that holds a SettingsService
        self.settings_factories = set()                         # functions that return one
        self.env_names = {}                                     # alias -> 'environ' | 'getenv', imported from os
        for node in self.nodes:
            self._index(node)

    def _index(self, node):
        if isinstance(node, SCOPE_TYPES):
            a = node.args
            self.params[node] = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs]
            if isinstance(node, FUNC_TYPES):
                self.funcs[node.name].append(node)
        elif isinstance(node, ast.ClassDef):
            self.classes[node.name].append(node)
        elif isinstance(node, ast.Call):
            self.calls.append(node)
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in ('append', 'extend') and node.args \
                    and isinstance(func.value, ast.Name):
                self.additions[(scope_of(node), func.value.id)].append((func.attr, node.args[0]))
        elif isinstance(node, ast.Return) and node.value is not None and function_of(node) is not None:
            self.returns[function_of(node)].append(node.value)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            scope = scope_of(node)
            for target in targets:
                if isinstance(target, ast.Name):
                    self.assigns[scope][target.id].append(node.value)
                    if scope is None and const_str(node.value) is not None:
                        self.consts[target.id] = node.value.value
                    elif scope is None and isinstance(node.value, (ast.Tuple, ast.List, ast.Set, ast.Dict)):
                        self.seqs[target.id] = node.value
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                name = alias.asname or alias.name
                if node.module == 'os' and alias.name in ('environ', 'getenv'):
                    self.env_names[name] = alias.name
                self.imports[name] = (self._import_path(node), alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                self.imports[alias.asname or alias.name.split('.')[0]] = (alias.name.replace('.', '/') + '.py', None)

    def _import_path(self, node):
        package = self.rel.split('/')[:-1]
        if node.level:
            package = package[:len(package) - (node.level - 1)]
            base = '/'.join(package + ([node.module.replace('.', '/')] if node.module else []))
        else:
            base = (node.module or '').replace('.', '/')
        return base + '.py'


@dataclass
class Prefix:
    """A read of a family of keys, not one: `.like('NAME_%')` or `.startswith('NAME_')` on `SystemSetting.key`."""
    expr: ast.AST
    like: bool


@dataclass
class Arm:
    """One read inside a function whose key depends on the function's parameters."""
    kind: str
    params: list            # the function's parameters the key is made of
    key_fn: object          # (bindings, free) -> templates | None


class Wrapper:
    def __init__(self, mod, func):
        self.mod = mod
        self.func = func
        self.arms = {}                      # id(read node) -> Arm
        self.is_method = isinstance(getattr(func, '_parent', None), ast.ClassDef)
        self.called = False


@dataclass
class Site:
    """One place a key is used. `key_fn(bindings, free)` names it (see Analysis.resolve)."""
    kind: str
    mod: Module
    node: ast.AST
    key_fn: object
    via: str = ''
    by_name: bool = False


class Analysis:
    def __init__(self, sources):
        self.modules = {rel: Module(rel, text) for rel, text in sorted(sources.items())}
        self.wrappers = {}                  # id(def node) -> Wrapper
        self.by_name = defaultdict(list)
        self.env_params = defaultdict(set)  # function node -> parameter names that hold the environment
        self.settings_params = defaultdict(set)     # function node -> parameter names handed a SettingsService
        self.accesses = []
        self.unresolved = []
        self._skipped = self._skipped_nodes()
        self._find_receivers()
        self._find_env_params()
        self._find_wrappers()
        self._collect()

    # -- modules and names ---------------------------------------------------------------------------------------

    def _module_alias(self, mod, alias):
        """The module of ours that `import x.y as alias` / `from x import y as alias` stands for."""
        target = mod.imports.get(alias)
        if not target:
            return None
        path, name = target
        for candidate in (path, path[:-3] + '/__init__.py', (path[:-3] + '/' + name + '.py') if name else None):
            if candidate in self.modules:
                return self.modules[candidate]
        return None

    def _imported(self, mod, alias):
        """(module, name) of `from m import name as alias`, when m is one of ours."""
        target = mod.imports.get(alias)
        if not target or target[1] is None or target[0] not in self.modules:
            return None
        return self.modules[target[0]], target[1]

    def _skipped_nodes(self):
        """What is not a use of a key: a migration's body (it seeds a row once) and the SettingsService itself, whose
        methods are the plumbing every read and write goes through (`os.environ.get(key)` with the caller's key)."""
        skipped = set()
        for mod in self.modules.values():
            for node in mod.nodes:
                if (mod.rel == MIGRATIONS and isinstance(node, FUNC_TYPES) and node.name.startswith('_migrate_')) \
                        or (isinstance(node, ast.ClassDef) and node.name == 'SettingsService'):
                    skipped.update(id(n) for n in ast.walk(node))
        return skipped

    # -- settings receivers ------------------------------------------------------------------------------------

    def _find_receivers(self):
        """Names that hold a SettingsService, to a fixed point: attributes, factories, and parameters a call hands one."""
        def size():
            return sum(len(m.settings_attrs) + len(m.settings_factories) for m in self.modules.values()) + sum(
                len(names) for names in self.settings_params.values())
        for _ in range(6):
            before = size()
            for mod in self.modules.values():
                for node in mod.nodes:
                    if isinstance(node, ast.Assign) and self.is_settings(mod, node.value):
                        for target in node.targets:
                            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) \
                                    and target.value.id in ('self', 'cls'):
                                mod.settings_attrs.add(target.attr)
                for func, values in mod.returns.items():
                    if values and all(self.is_settings(mod, v) for v in values):
                        mod.settings_factories.add(func.name)
                for call in mod.calls:
                    for func in self._callees(mod, call):
                        for param, arg in self._arguments(func, call):
                            if param not in self.settings_params[func] and self.is_settings(mod, arg):
                                self.settings_params[func].add(param)
            if size() == before:
                break

    def is_settings(self, mod, node, seen=None):
        seen = set() if seen is None else seen
        if id(node) in seen:
            return False
        seen.add(id(node))
        if isinstance(node, ast.BoolOp):
            return any(self.is_settings(mod, v, seen) for v in node.values)
        if isinstance(node, ast.IfExp):
            return self.is_settings(mod, node.body, seen) or self.is_settings(mod, node.orelse, seen)
        if isinstance(node, ast.Call):
            name = dotted(node.func) or ''
            if name.split('.')[-1] == 'SettingsService' or name.split('.')[-1] in mod.settings_factories:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr == 'get' and node.args \
                    and const_str(node.args[0]) == 'SETTINGS_SERVICE' and 'config' in (dotted(node.func.value) or ''):
                return True
        if isinstance(node, ast.Subscript) and const_str(node.slice) == 'SETTINGS_SERVICE':
            return True
        if isinstance(node, ast.Name):
            return self._name_is_settings(mod, node, seen)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
                and node.value.id in ('self', 'cls') and node.attr in mod.settings_attrs:
            return True
        return False

    def _name_is_settings(self, mod, node, seen):
        scope = scope_of(node)
        while True:
            values = mod.assigns[scope].get(node.id)
            if values:
                return any(self.is_settings(mod, v, seen) for v in values)
            if scope is not None and node.id in mod.params.get(scope, ()):
                return node.id in SETTINGS_PARAM_NAMES or node.id in self.settings_params.get(scope, ())
            if scope is None:
                return False
            scope = scope_of(scope)

    # -- the environment as a mapping --------------------------------------------------------------------------

    def is_environ(self, mod, node, seen=None):
        """`os.environ`, a copy of it, or a name or parameter that holds it."""
        seen = set() if seen is None else seen
        if id(node) in seen:
            return False
        seen.add(id(node))
        if dotted(node) == 'os.environ' or (isinstance(node, ast.Name) and mod.env_names.get(node.id) == 'environ'):
            return True
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == 'copy':
                return self.is_environ(mod, func.value, seen)
            return dotted(func) == 'dict' and len(node.args) == 1 and self.is_environ(mod, node.args[0], seen)
        if isinstance(node, ast.Name):
            scope = scope_of(node)
            while True:
                values = mod.assigns[scope].get(node.id)
                if values:
                    return any(self.is_environ(mod, v, seen) for v in values)
                if scope is not None and node.id in self.env_params.get(scope, ()):
                    return True
                if scope is None:
                    return False
                scope = scope_of(scope)
        return False

    def _find_env_params(self):
        """A function that is handed `os.environ` reads its parameter as the environment, and so on down the calls."""
        for _ in range(6):
            changed = False
            for mod in self.modules.values():
                for call in mod.calls:
                    for func in self._callees(mod, call):
                        for param, arg in self._arguments(func, call):
                            if param not in self.env_params[func] and self.is_environ(mod, arg):
                                self.env_params[func].add(param)
                                changed = True
            if not changed:
                break

    @staticmethod
    def _arguments(func, call):
        """[(parameter name, argument node)] of a call, by position and by keyword."""
        names = call_params(func)
        bound = [(names[i], arg) for i, arg in enumerate(call.args)
                 if i < len(names) and not isinstance(arg, ast.Starred)]
        return bound + [(kw.arg, kw.value) for kw in call.keywords if kw.arg]

    def _callees(self, mod, call):
        """The functions of ours that a call may run: same-module names, imported names, `module.function`, `self.m`.

        Calling a class runs its `__init__`.
        """
        func = call.func
        if isinstance(func, ast.Name):
            found = [f for f in mod.funcs.get(func.id, ()) if not isinstance(f._parent, ast.ClassDef)]
            found += self._constructors(mod, func.id)
            target = self._imported(mod, func.id)
            if target:
                found += [f for f in target[0].funcs.get(target[1], ()) if isinstance(f._parent, ast.Module)]
                found += self._constructors(target[0], target[1])
            return found
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            other = self._module_alias(mod, func.value.id)
            if other is not None:
                return [f for f in other.funcs.get(func.attr, ()) if isinstance(f._parent, ast.Module)] \
                    + self._constructors(other, func.attr)
            if func.value.id in ('self', 'cls'):
                return [f for f in mod.funcs.get(func.attr, ()) if isinstance(f._parent, ast.ClassDef)]
        return []

    @staticmethod
    def _constructors(mod, name):
        return [f for cls in mod.classes.get(name, ()) for f in cls.body
                if isinstance(f, FUNC_TYPES) and f.name == '__init__']

    # -- key expressions -----------------------------------------------------------------------------------------

    def resolve(self, mod, node, bindings=None, free=None, depth=0):
        """The templates a key expression can have ('KEY', 'PREFIX_{}'), or None when it cannot be named.

        `bindings` gives parameters a value (a wrapper's call site); `free` collects the parameters met unbound.
        """
        if depth > 8:
            return None
        bindings = bindings or {}
        text = const_str(node)
        if text is not None:
            return [text]
        if isinstance(node, ast.Name):
            return self._resolve_name(mod, node, bindings, free, depth)
        if isinstance(node, ast.Attribute):
            return self._resolve_attribute(mod, node)
        if isinstance(node, ast.JoinedStr):
            parts = ['']
            for value in node.values:
                piece = [value.value] if isinstance(value, ast.Constant) else (
                    self.resolve(mod, value.value, bindings, free, depth + 1) or ['{}'])
                parts = [p + q for p in parts for q in piece]
            return parts
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self.resolve(mod, node.left, bindings, free, depth + 1)
            right = self.resolve(mod, node.right, bindings, free, depth + 1)
            if left is None and right is None:
                return None
            return [a + b for a in (left or ['{}']) for b in (right or ['{}'])]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and const_str(node.left) is not None:
            return [re.sub(r'%[sdr]', '{}', node.left.value)]
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == 'format' and const_str(func.value) is not None:
                return [re.sub(r'\{[^{}]*\}', '{}', func.value.value)]
            if isinstance(func, ast.Attribute) and func.attr in ('upper', 'lower', 'strip') and not node.args:
                return self.resolve(mod, func.value, bindings, free, depth + 1)
            if isinstance(func, ast.Name) and func.id == 'str' and len(node.args) == 1:
                return self.resolve(mod, node.args[0], bindings, free, depth + 1)
            if isinstance(func, ast.Name):
                return self._resolve_call(mod, func.id, depth)
        if isinstance(node, (ast.IfExp, ast.BoolOp)):
            branches = [node.body, node.orelse] if isinstance(node, ast.IfExp) else node.values
            return self._alternatives(mod, branches, bindings, free, depth)
        return None

    def _alternatives(self, mod, nodes, bindings, free, depth):
        """The templates of several possible values; one that cannot be named stays as an unknown part."""
        found = []
        for node in nodes:
            if isinstance(node, ast.Constant) and not isinstance(node.value, str):
                continue                # None, False, 0: not a key
            templates = self.resolve(mod, node, bindings, free, depth + 1)
            found += templates if templates is not None else ['{}']
        return found or None

    def _resolve_name(self, mod, node, bindings, free, depth):
        if node.id in bindings:
            return bindings[node.id]
        found, is_param = [], False
        scope = scope_of(node)
        while True:
            values = mod.assigns[scope].get(node.id)
            if values:
                others = [v for v in values if not (isinstance(v, ast.Name) and v.id == node.id)]
                merged = self._alternatives(mod, others, bindings, free, depth)
                if merged and any(t != '{}' for t in merged):
                    found += merged
                    break
            if scope is not None and node.id in mod.params.get(scope, ()):
                is_param = True
                if free is not None:
                    free.add(node.id)
                break
            if scope is None:
                break
            scope = scope_of(scope)
        found += self._loop_keys(mod, node) or []       # the same name may also be a loop variable
        if not found and not is_param:
            imported = self._imported(mod, node.id)
            if node.id in mod.consts:
                found = [mod.consts[node.id]]
            elif imported and imported[1] in imported[0].consts:
                found = [imported[0].consts[imported[1]]]
        return list(dict.fromkeys(found)) or None

    def _resolve_call(self, mod, name, depth):
        """A key made by a helper of the same module (`_route_cursor_key(route)`): what its returns can be."""
        defs = [f for f in mod.funcs.get(name, ()) if not isinstance(f._parent, ast.ClassDef)]
        if len(defs) != 1:
            return None
        placeholders = {p: ['{}'] for p in mod.params.get(defs[0], ())}
        return self._alternatives(mod, mod.returns.get(defs[0], ()), placeholders, None, depth)

    def _resolve_attribute(self, mod, node):
        if isinstance(node.value, ast.Name):
            if (node.value.id in ('self', 'cls') or node.value.id[:1].isupper()) and node.attr in mod.consts:
                return [mod.consts[node.attr]]
            other = self._module_alias(mod, node.value.id)
            if other is not None and node.attr in other.consts:
                return [other.consts[node.attr]]
        return None

    def _loop_keys(self, mod, name_node):
        """The strings a loop variable takes, when the loop runs over a literal or a module-level constant."""
        node = name_node
        while hasattr(node, '_parent'):
            node = node._parent
            comprehension = isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp))
            loops = [node] if isinstance(node, ast.For) else (node.generators if comprehension else [])
            for loop in loops:
                position = self._target_position(loop.target, name_node.id)
                if position is not None:
                    keys = self._iter_items(mod, loop.iter, position)
                    if keys:
                        return keys
            if isinstance(node, FUNC_TYPES):
                break
        return None

    @staticmethod
    def _target_position(target, name):
        if isinstance(target, ast.Name):
            return 0 if target.id == name else None
        if isinstance(target, ast.Tuple):
            for i, elt in enumerate(target.elts):
                if isinstance(elt, ast.Name) and elt.id == name:
                    return i
        return None

    def _iter_items(self, mod, it, position, depth=0):
        """The key templates at `position` of every item a loop runs over; None unless all of them can be named."""
        if depth > 6:
            return None
        if isinstance(it, ast.Call) and isinstance(it.func, ast.Name) and it.args and it.func.id in (
                'sorted', 'list', 'tuple', 'set', 'frozenset', 'reversed'):
            return self._iter_items(mod, it.args[0], position, depth + 1)
        if isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute) and it.func.attr in ('items', 'keys'):
            return self._iter_items(mod, it.func.value, position if it.func.attr == 'items' else 0, depth + 1)
        if isinstance(it, ast.Name):
            scope = scope_of(it)
            values = mod.assigns[scope].get(it.id, [])
            if len(values) == 1:
                items = self._iter_items(mod, values[0], position, depth + 1)
                added = self._added_items(mod, scope, it.id, depth)
                return None if items is None or added is None else items + added
            if not values and it.id in mod.seqs:
                return self._iter_items(mod, mod.seqs[it.id], position, depth + 1)
            return None
        if isinstance(it, ast.Dict):
            nodes = [k for k in it.keys if k is not None]
        elif isinstance(it, (ast.Tuple, ast.List, ast.Set)):
            nodes = [elt.elts[position] if isinstance(elt, (ast.Tuple, ast.List)) and len(elt.elts) > position else elt
                     for elt in it.elts]
        else:
            return None
        items = []
        for node in nodes:
            templates = self.resolve(mod, node, None, None, depth + 1)
            if templates is None:
                return None
            items += templates
        return items

    def _added_items(self, mod, scope, name, depth):
        """What `name.append(x)` / `name.extend((...))` add to a list built in the same scope; None when unnameable."""
        items = []
        for how, arg in mod.additions.get((scope, name), ()):
            found = self.resolve(mod, arg, None, None, depth + 1) if how == 'append' else (
                self._iter_items(mod, arg, 0, depth + 1))
            if found is None:
                return None
            items += found
        return items

    # -- the read forms ------------------------------------------------------------------------------------------

    def direct_sites(self, mod):
        for node in mod.nodes:
            if id(node) in self._skipped:
                continue
            for kind, key in self._direct(mod, node):
                yield Site(kind, mod, node, self._expression(mod, key))
            declared = self._declared(node)
            if declared is not None:
                yield Site('settings', mod, node, self._declaration(mod, declared))

    @staticmethod
    def _declared(node):
        """The value of a key declaration (`enabled_by='KEY'`, `settings_keys = (...)`), else None."""
        value = None
        if isinstance(node, ast.keyword) and node.arg in DECLARATION_KEYWORDS:
            value = node.value
        elif isinstance(node, ast.Assign) and any(
                (t.id if isinstance(t, ast.Name) else getattr(t, 'attr', None)) in DECLARATION_ATTRIBUTES
                for t in node.targets):
            value = node.value
        return None if isinstance(value, ast.Constant) and value.value is None else value   # `enabled_by=None`

    def _declaration(self, mod, value):
        return lambda bindings, free: self.resolve(mod, value, bindings, free) or self._iter_items(mod, value, 0)

    def _expression(self, mod, expr):
        if isinstance(expr, Prefix):
            def prefix_fn(bindings, free):
                found = self.resolve(mod, expr.expr, bindings, free)
                return None if found is None else [t.replace('%', '{}') if expr.like else t + '{}' for t in found]
            return prefix_fn
        return lambda bindings, free: self.resolve(mod, expr, bindings, free)

    def _direct(self, mod, node):
        """(kind, key expression) of a direct read or write at this node."""
        if isinstance(node, ast.Call):
            func = node.func
            name = dotted(func) or ''
            if isinstance(func, ast.Attribute) and func.attr in SETTINGS_READ_METHODS | SETTINGS_WRITE_METHODS \
                    and self.is_settings(mod, func.value):
                key = self._first_arg(node)
                if key is not None:
                    yield ('write' if func.attr in SETTINGS_WRITE_METHODS else 'settings'), key
                return
            getter = name in ENV_GETTERS or (isinstance(func, ast.Name) and mod.env_names.get(func.id) == 'getenv')
            if not getter and isinstance(func, ast.Attribute) and func.attr in ('get', 'pop') \
                    and self.is_environ(mod, func.value):
                getter = True
            if getter:
                key = self._first_arg(node)
                if key is not None:
                    yield 'env', key
                return
            yield from self._database(node, func, name)
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load) and self.is_environ(mod, node.value):
            yield 'env', node.slice
        elif isinstance(node, ast.Constant):
            for key in self._sql_keys(node):
                yield 'db', key
        elif isinstance(node, ast.Compare):
            if any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops) \
                    and any(self.is_environ(mod, c) for c in node.comparators):
                yield 'env', node.left
            if any(isinstance(op, ast.Eq) for op in node.ops):
                for side, other in ((node.left, node.comparators[0]), (node.comparators[0], node.left)):
                    if dotted(side) == 'SystemSetting.key':
                        yield 'db', other

    @staticmethod
    def _first_arg(call):
        if call.args and not isinstance(call.args[0], ast.Starred):
            return call.args[0]
        return next((kw.value for kw in call.keywords if kw.arg == 'key'), None)

    @staticmethod
    def _database(node, func, name):
        if name.endswith('SystemSetting'):
            key = next((kw.value for kw in node.keywords if kw.arg == 'key'), None)
            if key is not None:
                yield 'write', key
            return
        if not isinstance(func, ast.Attribute):
            return
        if func.attr == 'get' and len(node.args) >= 2 and (dotted(node.args[0]) or '').endswith('SystemSetting'):
            yield 'db', node.args[1]
        elif name.endswith('SystemSetting.query.get') and node.args:
            yield 'db', node.args[0]
        elif func.attr == 'filter_by' and 'SystemSetting' in ast.dump(func.value):
            key = next((kw.value for kw in node.keywords if kw.arg == 'key'), None)
            if key is not None:
                yield 'db', key
        elif func.attr == 'in_' and dotted(func.value) == 'SystemSetting.key' and node.args:
            arg = node.args[0]
            for elt in (arg.elts if isinstance(arg, (ast.Tuple, ast.List, ast.Set)) else [arg]):
                yield 'db', elt
        elif func.attr in ('like', 'ilike', 'startswith') and dotted(func.value) == 'SystemSetting.key' and node.args:
            yield 'db', Prefix(node.args[0], like=func.attr != 'startswith')

    @staticmethod
    def _sql_keys(node):
        """Keys quoted in SQL text that touches system_setting (`... WHERE key = 'NAME'`)."""
        text = const_str(node)
        if text is None or 'system_setting' not in text.lower() or not SQL_SHAPE.search(text):
            return []
        return [ast.Constant(value=name) for name in dict.fromkeys(re.findall(r"'([A-Z][A-Z0-9_]{2,})'", text))]

    # -- wrappers ------------------------------------------------------------------------------------------------

    def _find_wrappers(self):
        """Functions whose parameters make up a key, to a fixed point: a wrapper's caller can itself be one."""
        for _ in range(8):
            added = False
            for site in self._sites():
                func = function_of(site.node)
                if func is None:
                    continue
                free = set()
                site.key_fn({}, free)
                params = [p for p in call_params(func) if p in free]
                wrapper = self.wrappers.get(id(func))
                if not params or (wrapper is not None and id(site.node) in wrapper.arms):
                    continue
                if wrapper is None:
                    wrapper = self.wrappers[id(func)] = Wrapper(site.mod, func)
                    self.by_name[func.name].append(wrapper)
                wrapper.arms[id(site.node)] = Arm(site.kind, params, site.key_fn)
                added = True
            if not added:
                break

    def _sites(self):
        for mod in self.modules.values():
            yield from self.direct_sites(mod)
            yield from self.wrapper_call_sites(mod)

    def wrapper_call_sites(self, mod):
        for call in mod.calls:
            if id(call) in self._skipped:
                continue
            for wrapper, by_name in self._matching(mod, call):
                for arm in list(wrapper.arms.values()):
                    key_fn = self._through(mod, call, wrapper, arm)
                    if key_fn is not None:
                        wrapper.called = True
                        yield Site(arm.kind, mod, call, key_fn, via=qualname(wrapper.func), by_name=by_name)

    def _matching(self, mod, call):
        """[(wrapper, matched by name only)] for a call, by the ways this code base calls its own helpers."""
        func = call.func
        found = []
        if isinstance(func, ast.Name):
            for wrapper in self.by_name.get(func.id, ()):
                if wrapper.is_method:
                    continue
                imported = self._imported(mod, func.id)
                if wrapper.mod is mod or (imported and imported[0] is wrapper.mod and imported[1] == func.id):
                    found.append((wrapper, False))
        elif isinstance(func, ast.Attribute):
            other = self._module_alias(mod, func.value.id) if isinstance(func.value, ast.Name) else None
            for wrapper in self.by_name.get(func.attr, ()):
                if not wrapper.is_method and other is wrapper.mod:
                    found.append((wrapper, False))
                elif wrapper.is_method and other is None and func.attr not in NOT_MATCHED_BY_NAME:
                    found.append((wrapper, wrapper.mod is not mod))
        return found

    def _through(self, mod, call, wrapper, arm):
        """The key function of a call of `wrapper`, or None when the call does not pass what the key is made of."""
        passed = {}
        arguments = dict(self._arguments(wrapper.func, call))
        defaults = self._defaults(wrapper.func)
        for param in arm.params:
            if param in arguments:
                passed[param] = (mod, arguments[param])
            elif param in defaults:
                passed[param] = (wrapper.mod, defaults[param])
            else:
                return None
            node = passed[param][1]
            if isinstance(node, ast.Constant) and not isinstance(node.value, str):
                return None             # `switch=None`: nothing is read

        def key_fn(bindings, free):
            bound = {}
            for param, (where, node) in passed.items():
                resolved = self.resolve(where, node, bindings if where is mod else None, free if where is mod else None)
                bound[param] = resolved if resolved is not None else ['{}']
            return arm.key_fn(bound, None)
        return key_fn

    @staticmethod
    def _defaults(func):
        positional = positional_params(func)
        found = dict(zip(positional[len(positional) - len(func.args.defaults):], func.args.defaults))
        found.update({a.arg: d for a, d in zip(func.args.kwonlyargs, func.args.kw_defaults) if d is not None})
        return found

    # -- collection ----------------------------------------------------------------------------------------------

    def _collect(self):
        seen = set()
        for site in self._sites():
            func = function_of(site.node)
            free = set()
            site.key_fn({}, free)
            wrapped = [p for p in call_params(func) if p in free] if func is not None else []
            wrapper = self.wrappers.get(id(func))
            if wrapped and wrapper is not None and wrapper.called:
                continue                # inside a wrapper: its callers name the keys
            # A function nobody calls with a key (a route handler with an id in the key) stands for itself, the
            # parameter being the unknown part of a pattern.
            templates = site.key_fn({p: ['{}'] for p in wrapped}, None)
            if site.by_name and templates is not None:
                templates = [t for t in templates if KEY_SHAPE.fullmatch(t)]
            if templates == []:
                continue                # nothing to name: an empty declaration, or a by-name match that is no key
            usable = [t for t in templates or []
                      if not is_pattern(t) or len(t.replace('{}', '')) >= MIN_PATTERN_LITERAL]
            leftover = [t for t in templates or [] if t not in usable]
            where = dict(path=site.mod.rel, line=site.node.lineno, function=qualname(func), via=site.via,
                         by_name=site.by_name)
            if usable:
                marker = (site.mod.rel, site.node.lineno, site.kind, tuple(usable))
                if marker not in seen:
                    seen.add(marker)
                    self.accesses.append(Access(site.kind, tuple(dict.fromkeys(usable)), **where))
            if leftover or not usable:
                reason = ', '.join(leftover) if leftover else self._why(site)
                marker = (site.mod.rel, site.node.lineno, site.kind, reason)
                if marker not in seen:
                    seen.add(marker)
                    self.unresolved.append(Access(site.kind, (), reason=reason, **where))

    @staticmethod
    def _why(site):
        node = site.node
        try:
            return ast.unparse(node)[:80]
        except Exception:
            return type(node).__name__

    # -- results -------------------------------------------------------------------------------------------------

    def keys(self):
        """{literal key: [Access]}"""
        found = defaultdict(list)
        for access in self.accesses:
            for key in access.keys:
                if not is_pattern(key):
                    found[key].append(access)
        return dict(found)

    def patterns(self):
        """{pattern: [Access]}"""
        found = defaultdict(list)
        for access in self.accesses:
            for key in access.keys:
                if is_pattern(key):
                    found[key].append(access)
        return dict(found)


def python_roots(root=ROOT):
    """The top-level files and directories that hold Python (a directory counts when it has a module of its own)."""
    found = set()
    for entry in sorted(Path(root).iterdir()):
        if entry.name.startswith(('.', '__')):
            continue
        if entry.is_file() and entry.suffix == '.py' or entry.is_dir() and any(entry.glob('*.py')):
            found.add(entry.name)
    return found


def repo_sources(root=ROOT):
    sources = {}
    for entry in APP_ROOTS:
        path = Path(root) / entry
        files = [path] if path.is_file() else sorted(path.rglob('*.py'))
        for file in files:
            sources[file.relative_to(root).as_posix()] = file.read_text(encoding='utf-8')
    return sources


def scan_sources(sources):
    """Scan {relative path: source text}; the entry point for fixtures."""
    return Analysis(sources)


def scan_repo(root=ROOT):
    return scan_sources(repo_sources(root))
