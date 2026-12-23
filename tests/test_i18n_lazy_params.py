"""No parameters in a lazy string (docs/i18n.md, "Marking text in Python").

Flask-Babel's LazyString defines `__html__` (returning `str(self)`), so Jinja treats every lazy string as safe
markup and prints it without escaping. A constant label is harmless; `lazy_gettext('… %(x)s', x=value)` with a
value from a scanner, a user or the database would reach the page as HTML. Text with values is built with
`gettext` where it is shown. Static check over the source (ast), so a new one fails before it reaches a template.
"""
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = ('app.py', 'routes', 'services', 'utils')

#: Lazy function -> index of its msgid argument.
LAZY = {'lazy_gettext': 0, 'lazy_ngettext': 0, 'lazy_pgettext': 1, 'lazy_npgettext': 1}

#: (file, msgid) -> why its values can never carry markup. Each entry needs a test that holds the reason. Empty
#: since I18N-09: the six scanner resource labels are built with gettext where they are shown.
ALLOWED = {}


def _files(root):
    for source in SOURCES:
        path = root / source
        if path.is_file():
            yield path
        elif path.is_dir():
            yield from sorted(path.rglob('*.py'))


def _parameterised_lazy_calls(root):
    found = []
    for path in _files(root):
        rel = path.relative_to(root).as_posix()
        for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
            if not isinstance(node, ast.Call) or not node.keywords:
                continue
            name = getattr(node.func, 'id', None) or getattr(node.func, 'attr', None)
            if name not in LAZY:
                continue
            index = LAZY[name]
            arg = node.args[index] if len(node.args) > index else None
            msgid = arg.value if isinstance(arg, ast.Constant) else ast.unparse(arg) if arg else ''
            found.append((rel, node.lineno, msgid))
    return found


def test_no_lazy_string_takes_parameters():
    found = [(rel, line, msgid) for rel, line, msgid in _parameterised_lazy_calls(ROOT)
             if (rel, msgid) not in ALLOWED]
    assert found == []


def test_every_exception_is_still_there():
    """A fixed exception leaves the list, so the list never excuses a new call with an old msgid."""
    present = {(rel, msgid) for rel, _line, msgid in _parameterised_lazy_calls(ROOT)}
    assert set(ALLOWED) - present == set()


def test_resource_labels_are_translated_where_shown_and_escaped():
    """The six labels that were parameterised lazy strings (I18N-05): built by gettext each time they are turned
    into text, and escaped by Jinja like any str (no `__html__`)."""
    from unittest.mock import patch
    from jinja2 import Environment
    from services import setting_registry as registry
    spec = registry.SETTINGS[registry.resource_key('Trivy', 'CPU_REQUEST')]
    assert not hasattr(spec.label, '__html__')
    assert str(spec.label) == 'Trivy CPU request'
    with patch.object(registry, 'gettext', lambda s, **kw: '«' + s % kw + '»'):
        assert str(spec.label) == '«Trivy CPU request»'
    label = registry.RESOURCE_FIELD_LABELS['CPU_LIMIT']('<b>x</b>')
    assert '&lt;b&gt;' in Environment(autoescape=True).from_string('{{ l }}').render(l=label)


def test_the_check_catches_keywords_and_star_star(tmp_path, monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], 'SOURCES', ('services',))
    (tmp_path / 'services').mkdir()
    (tmp_path / 'services' / 'x.py').write_text(
        "from flask_babel import lazy_gettext, lazy_pgettext, lazy_ngettext\n"
        "A = lazy_gettext('Hi %(name)s', name=user.name)\n"
        "B = lazy_pgettext('ctx', 'On %(host)s', **values)\n"
        "C = lazy_ngettext('%(num)s item', '%(num)s items', n, kind=k)\n"
        "D = lazy_gettext('Constant')\n"
        "E = babel.lazy_gettext('Via %(x)s', x=1)\n")
    assert [(line, msgid) for _rel, line, msgid in _parameterised_lazy_calls(tmp_path)] == [
        (2, 'Hi %(name)s'), (3, 'On %(host)s'), (4, '%(num)s item'), (6, 'Via %(x)s')]
