"""Every icon name the app asks for exists in the Lucide sprite (static/icons/lucide.svg).

A name the sprite does not have renders as nothing, silently: template compilation does not catch it (a known trap of the design system).
`database` (the sidebar's "Package registries") was drawn as an empty space that way. This test reads every place a
name comes from:

- templates, through Jinja's own parser: `icon(...)` / `ic(...)`, the macros that take an icon parameter
  (`ui.stat_card(icon=…)`, `card_head(title, 'shield')`, their defaults), names from a `{% for … in [literal] %}`,
  a `{% set %}` (conditionals and dict `.get(key, default)` included);
- Python: `icon=` keyword arguments, `'icon':` dict entries, module constants named `*ICON*`, and the two functions
  that return names (`FindingsService._detect_scm`, `IssueLink.tracker_icon`);
- JavaScript (static/js and inline scripts): `renderIcon(…)`, `renderSvgIcon(…)`, `icon(…)`, literal or ternary.

A name that is not a literal (an attribute of a Python object, a helper's own parameter) is a dynamic site. Each is
listed below with where its values come from; a new dynamic site fails until it is added with its reason, and an
entry whose site is gone fails too, so the list only shrinks.
"""
import ast
import os
import re
import sys
import unittest
from pathlib import Path

from jinja2 import Environment, nodes

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

ROOT = Path(__file__).resolve().parent.parent
SPRITE = set(re.findall(r'<symbol id="([^"]+)"', (ROOT / 'static' / 'icons' / 'lucide.svg').read_text()))
TEMPLATES = ROOT / 'templates'
PYTHON_DIRS = ('services', 'routes', 'models', 'utils')
ICON_CALLS = {'icon', 'ic'}                  # the macro (partials/icons.html) and components.html's alias of it
ICON_PARAMS = {'icon', 'icon_name', 'icon_name_'}

#: Template sites whose name is not a literal, and where their values come from. (template, expression).
DYNAMIC_TEMPLATE_SITES = {
    ('finding.html', 'issue_link.tracker_icon'): 'IssueLink.tracker_icon, checked below',
    ('finding.html', 'gl.tracker_icon'): "IssueLink.tracker_icon of the SCA group's issue (INTG-12 part D), checked below",
    ('issue_rules/detail.html', 'x.link.tracker_icon'): 'IssueLink.tracker_icon of a rule decision (INTG-12 part B), checked below',
    ('project.html', 'issue.tracker_icon'): 'IssueLink.tracker_icon, checked below (routes/projects.py project_issues)',
    ('reports/issues.html', 'issue.tracker_icon'): 'IssueLink.tracker_icon, checked below (routes/reports.py)',
    ('partials/components.html', 'link.tracker_icon'): 'IssueLink.tracker_icon, checked below (ui.tracker_chip, INTG-09 C)',
    ('project.html', 'project.info.scm_icon'): 'FindingsService._detect_scm, checked below',
    ('partials/hint_card.html', 'hint.icon'): 'services/hints.py Hint(icon=…), checked with the Python keywords',
    ('partials/whats_new_list.html', 'e.icon'): 'services/whats_new.py Entry(icon=…), checked with the Python keywords',
    ('partials/whats_new_list.html', 'h.icon'): 'services/hints.py Hint(icon=…), checked with the Python keywords',
    ('partials/components.html', 'assessment.icon'): 'threat_assessment_service ICONS, checked with the constants',
    ('partials/components.html', 'r.icon'): 'threat_assessment_service Reason(icon=…), checked with the keywords',
    # PROFILE-02: the Profile overview's contribution tiles and feed rows.
    ('partials/profile_overview.html', 'tile.icon'): "services/profile_metrics_service.py CONTRIBUTION_TILES 'icon' entries, checked with the Python keywords",
    ('partials/profile_overview.html', 'row.icon'): 'services/profile_metrics_service.py FAMILY_ICONS, a module constant named *ICON*, checked with the constants',
    # CIGEN-03: the CI targets of the integration wizard and its doc pages.
    ('integration/_step_ci.html', 't.icon'): 'services/ci_targets.py CiTarget(icon=…), checked with the keywords',
    ('integration/_step_code.html', 'target.icon'): 'services/ci_targets.py CiTarget(icon=…), checked with the keywords',
    ('integration/ci.html', 't.icon'): 'services/ci_targets.py CiTarget(icon=…), checked with the keywords',
    ('integration/ci_index.html', 't.icon'): 'services/ci_targets.py CiTarget(icon=…), checked with the keywords',
    ('integration/scanner.html', 't.icon'): 'services/ci_targets.py CiTarget(icon=…), checked with the keywords',
    # INTG-05 part A: the binding's provider, guarded in the template by `in ('gitlab', 'github')`, else 'bug'.
    ('projects/_issue_tracker_binding.html', 's.connection.provider'): "guarded: 'gitlab' or 'github', else 'bug'",
    # NAV-01: the sidebar menu, drawn from its registry.
    ('partials/sidebar.html', 'e.icon'): 'services/navigation.py Item(icon=…), checked with the Python keywords',
    ('partials/sidebar.html', 'c.icon'): 'services/navigation.py Item(icon=…), checked with the Python keywords',
    # NAV-01 part 3 (K4): the footer's icon buttons, from the registry's FOOTER.
    ('base.html', 'link.icon'): 'services/navigation.py Item(icon=…) of FOOTER, checked with the Python keywords',
    # RUNNER-01 part 1.2: the status badge of the runners list.
    ('scan_runners/list.html', 'row.status_icon'): 'routes/scan_runners.py STATUS_ICONS, a module constant named *ICONS*, checked with the constants',
}

#: JavaScript calls whose name is not a literal. (file, first argument).
DYNAMIC_JS_SITES = {
    ('static/js/secops.js', 'name'): 'renderIcon(name) wrappers: their callers are checked',
}


def _env():
    return Environment(extensions=['jinja2.ext.i18n'])


def _text(node):
    """A short source form of a Jinja expression, for the dynamic-site list."""
    if isinstance(node, nodes.Name):
        return node.name
    if isinstance(node, nodes.Const):
        return repr(node.value)
    if isinstance(node, nodes.Getattr):
        return f'{_text(node.node)}.{node.attr}'
    if isinstance(node, nodes.Getitem):
        return f'{_text(node.node)}[{_text(node.arg)}]'
    if isinstance(node, nodes.Call):
        return f'{_text(node.node)}(…)'
    return type(node).__name__


class _Template:
    """One parsed template: its assignments, loop variables and macros, for resolving a name to its literals."""

    def __init__(self, path):
        self.path = path
        self.name = str(path.relative_to(TEMPLATES))
        self.tree = _env().parse(path.read_text())
        self.sets = {}      # name -> [expression]
        self.loops = {}     # name -> [literal values]
        for node in self.tree.find_all(nodes.Assign):
            if isinstance(node.target, nodes.Name):
                self.sets.setdefault(node.target.name, []).append(node.node)
        for loop in self.tree.find_all(nodes.For):
            self._loop(loop)
        self.macros = {m.name: m for m in self.tree.find_all(nodes.Macro)}

    def _loop(self, loop):
        if not isinstance(loop.iter, (nodes.List, nodes.Tuple)):
            return
        targets = loop.target.items if isinstance(loop.target, nodes.Tuple) else [loop.target]
        for index, target in enumerate(targets):
            if not isinstance(target, nodes.Name):
                continue
            values = []
            for item in loop.iter.items:
                element = item.items[index] if isinstance(item, nodes.Tuple) and len(targets) > 1 else item
                if isinstance(element, nodes.Const):
                    values.append(element.value)
            self.loops.setdefault(target.name, []).extend(values)

    def resolve(self, node, params=()):
        """(literal names, dynamic expressions, macro parameters) of an expression."""
        names, dynamic, used = set(), set(), set()
        if isinstance(node, nodes.Const):
            if isinstance(node.value, str) and node.value:
                names.add(node.value)
        elif isinstance(node, nodes.CondExpr):
            for part in (node.expr1, node.expr2):
                if part is not None:
                    self._merge((names, dynamic, used), self.resolve(part, params))
        elif isinstance(node, nodes.Dict):
            for pair in node.items:
                self._merge((names, dynamic, used), self.resolve(pair.value, params))
        elif isinstance(node, nodes.Name) and node.name in params:
            used.add(node.name)
        elif isinstance(node, nodes.Name) and node.name in self.loops:
            names.update(self.loops[node.name])
        elif isinstance(node, nodes.Name) and node.name in self.sets:
            for value in self.sets[node.name]:
                self._merge((names, dynamic, used), self.resolve(value, params))
        elif (isinstance(node, nodes.Call) and isinstance(node.node, nodes.Getattr) and node.node.attr == 'get'
              and isinstance(node.node.node, nodes.Name) and node.node.node.name in self.sets):
            for value in self.sets[node.node.node.name]:
                self._merge((names, dynamic, used), self.resolve(value, params))
            for arg in node.args[1:]:
                self._merge((names, dynamic, used), self.resolve(arg, params))
        elif isinstance(node, nodes.Filter) and node.name == 'default':
            self._merge((names, dynamic, used), self.resolve(node.node, params))
            for arg in node.args:
                self._merge((names, dynamic, used), self.resolve(arg, params))
        else:
            dynamic.add(_text(node))
        return names, dynamic, used

    @staticmethod
    def _merge(into, part):
        for target, source in zip(into, part):
            target.update(source)


def _callee(call):
    if isinstance(call.node, nodes.Name):
        return call.node.name
    if isinstance(call.node, nodes.Getattr):
        return call.node.attr
    return None


def _scan_templates():
    """(names by template, dynamic sites) over every template."""
    templates = [_Template(path) for path in sorted(TEMPLATES.rglob('*.html'))]
    # Macros whose parameter becomes an icon name: (macro name) -> {param: index}; defaults are names too.
    icon_macros, found, dynamic = {}, {}, set()

    def add(template, names):
        found.setdefault(template.name, set()).update(names)

    for template in templates:
        for macro in template.macros.values():
            params = [arg.name for arg in macro.args]
            for call in macro.find_all(nodes.Call):
                if _callee(call) in ICON_CALLS and call.args:
                    _names, _dyn, used = template.resolve(call.args[0], params)
                    for param in used:
                        icon_macros.setdefault(macro.name, {})[param] = params.index(param)
            for param, default in zip(params[len(params) - len(macro.defaults):], macro.defaults):
                if param in icon_macros.get(macro.name, {}):
                    add(template, template.resolve(default)[0])
    for template in templates:
        for call in template.tree.find_all(nodes.Call):
            callee = _callee(call)
            macro_params = set()
            enclosing = [m for m in template.macros.values() if call in list(m.find_all(nodes.Call))]
            for macro in enclosing:
                macro_params.update(arg.name for arg in macro.args)
            args = []
            if callee in ICON_CALLS:
                args = call.args[:1] + [kw.value for kw in call.kwargs if kw.key == 'name']
            elif callee in icon_macros:
                for param, index in icon_macros[callee].items():
                    args += [call.args[index]] if len(call.args) > index else []
                    args += [kw.value for kw in call.kwargs if kw.key == param]
            else:
                args = [kw.value for kw in call.kwargs if kw.key in ICON_PARAMS]
            for arg in args:
                names, dyn, _used = template.resolve(arg, macro_params)
                add(template, names)
                dynamic.update((template.name, text) for text in dyn)
    return found, dynamic


def _python_files():
    for directory in PYTHON_DIRS:
        yield from sorted((ROOT / directory).rglob('*.py'))
    yield ROOT / 'app.py'


def _scan_python():
    """{file: names} from icon= keywords, 'icon': dict entries and *ICON* module constants."""
    found = {}
    for path in _python_files():
        tree = ast.parse(path.read_text())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == 'icon':
                names.update(_py_strings(node.value))
            elif isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and key.value == 'icon':
                        names.update(_py_strings(value))
            elif isinstance(node, ast.Assign) and any(
                    isinstance(t, ast.Name) and {'ICON', 'ICONS'} & set(t.id.split('_')) for t in node.targets):
                value = node.value
                names.update(_py_strings(ast.List(elts=value.values, ctx=ast.Load()) if isinstance(value, ast.Dict)
                                         else value))
        if names:
            found[str(path.relative_to(ROOT))] = names
    return found


def _py_strings(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value} if node.value else set()
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return set().union(*(_py_strings(e) for e in node.elts)) if node.elts else set()
    if isinstance(node, ast.IfExp):
        return _py_strings(node.body) | _py_strings(node.orelse)
    return set()


_JS_CALL = re.compile(r'(?<![\w.])(?:window\.SecOps\.|SecOps\.)?(renderIcon|renderSvgIcon|icon)\(\s*')


def _js_sources():
    for path in sorted((ROOT / 'static' / 'js').glob('*.js')):
        yield str(path.relative_to(ROOT)), path.read_text()
    for path in sorted(TEMPLATES.rglob('*.html')):
        scripts = re.findall(r'<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>', path.read_text(), re.S)
        if scripts:
            yield str(path.relative_to(ROOT)), '\n'.join(scripts)


def _first_argument(text, start):
    depth, i = 0, start
    while i < len(text):
        char = text[i]
        if char in '([{':
            depth += 1
        elif char in ')]}':
            if depth == 0:
                return text[start:i]
            depth -= 1
        elif char == ',' and depth == 0:
            return text[start:i]
        elif char in '\'"`':
            end = text.index(char, i + 1)
            i = end
        i += 1
    return text[start:]


def _scan_js():
    """({file: names}, {(file, argument)} of non-literal first arguments)."""
    found, dynamic = {}, set()
    for name, text in _js_sources():
        for match in _JS_CALL.finditer(text):
            before = text[max(0, match.start() - 9):match.start()]
            if 'function' in before:        # the helper's own definition
                continue
            argument = _first_argument(text, match.end()).strip()
            literals = re.findall(r"'([^']*)'|\"([^\"]*)\"", argument)
            values = {a or b for a, b in literals}
            if literals and re.fullmatch(r"""(?:[^'"?:]+\?\s*)?(['"][^'"]*['"])(\s*:\s*['"][^'"]*['"])?""", argument):
                found.setdefault(name, set()).update(v for v in values if v)
            elif not literals and re.fullmatch(r'[A-Za-z_$][\w$]*', argument):
                dynamic.add((name, argument))
            else:
                found.setdefault(name, set()).update(v for v in values if v)
                if not literals:
                    dynamic.add((name, argument))
    return found, dynamic


def _missing(found):
    return {where: sorted(names - SPRITE) for where, names in found.items() if names - SPRITE}


class SpriteIconNamesTest(unittest.TestCase):

    def test_the_sprite_is_read(self):
        self.assertGreater(len(SPRITE), 100)
        self.assertIn('shield', SPRITE)

    def test_every_template_name_is_in_the_sprite(self):
        found, _dynamic = _scan_templates()
        self.assertGreater(sum(len(v) for v in found.values()), 150, 'the scan finds the template names')
        self.assertEqual(_missing(found), {})

    def test_every_dynamic_template_site_is_listed_with_its_source(self):
        _found, dynamic = _scan_templates()
        self.assertEqual(sorted(dynamic - set(DYNAMIC_TEMPLATE_SITES)), [],
                         'a new non-literal icon name: list it in DYNAMIC_TEMPLATE_SITES with where it comes from')
        self.assertEqual(sorted(set(DYNAMIC_TEMPLATE_SITES) - dynamic), [], 'this site is gone: remove its entry')

    def test_every_python_name_is_in_the_sprite(self):
        found = _scan_python()
        self.assertIn('services/hints.py', found)
        self.assertIn('services/threat_assessment_service.py', found)
        self.assertEqual(_missing(found), {})

    def test_the_functions_that_return_names_return_sprite_names(self):
        from services.findings_service import FindingsService
        for url in ('https://gitlab.example.com/a', 'https://github.com/a', 'https://bitbucket.org/a',
                    'https://dev.azure.com/a', 'https://git.example.com/a'):
            with self.subTest(url):
                self.assertIn(FindingsService._detect_scm(url)[0], SPRITE)
        from types import SimpleNamespace
        from models.dashboard import IssueLink
        for tracker in ('gitlab', 'github', 'jira', 'azure_devops', 'other'):
            with self.subTest(tracker):
                self.assertIn(IssueLink.tracker_icon.fget(SimpleNamespace(tracker_type=tracker)), SPRITE)

    def test_every_javascript_name_is_in_the_sprite(self):
        found, dynamic = _scan_js()
        self.assertIn('static/js/secops.js', found)
        self.assertEqual(_missing(found), {})
        self.assertEqual(sorted(dynamic - set(DYNAMIC_JS_SITES)), [],
                         'a new non-literal icon name in JavaScript: list it in DYNAMIC_JS_SITES')
        self.assertEqual(sorted(set(DYNAMIC_JS_SITES) - dynamic), [], 'this site is gone: remove its entry')

    def test_the_scanner_sees_a_missing_name(self):
        """The check itself, on a name that cannot be in the sprite."""
        template = _env().parse("{{ icon('no-such-icon-dast02') }}{{ ui.stat_card(icon='also-missing') }}")
        calls = [c for c in template.find_all(nodes.Call)]
        literal = {c.args[0].value for c in calls if _callee(c) in ICON_CALLS}
        keyword = {kw.value.value for c in calls for kw in c.kwargs if kw.key in ICON_PARAMS}
        self.assertEqual((literal | keyword) - SPRITE, {'no-such-icon-dast02', 'also-missing'})


if __name__ == '__main__':
    unittest.main()
