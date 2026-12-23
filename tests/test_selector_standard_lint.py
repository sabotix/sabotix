"""SELECTOR-STD-01 P11: a Product / Project / Environment choice is `ui.scope_select`, nowhere else.

Reads the template tree (no database, no app). Fails when

* a template writes a `<select>` by hand whose `name` is one of the scope field names (SCOPE_FIELDS), or
* a template defines a macro of its own that draws a scope picker (a name such as `product_project_filter` or
  `scope_picker`) instead of calling `ui.scope_select`,

unless the template and the field (or the macro) are on the commented allowlists below. An allowlist entry is a
decision, with its reason; one that no longer matches anything fails too, so the list shrinks as the controls move.

To fix a failure: draw the control with `ui.scope_select` over `options_for(user, action, ...)` (or
`options_from_rows` for the page's own rows), register it in `SCOPE_PICKERS` with an adapter in
`tests/test_scope_pickers_option_sets.py`, and run `require_offered` in the POST that takes the id. See
the frontend rule and the parameter list above the macro in templates/partials/components.html.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / 'templates'
MACRO_FILE = 'templates/partials/components.html'

#: The posted names a scope choice has had. `product_type_id` is a Product, `product_id` a Project (the hierarchy was
#: renamed, the fields were not), `prod_type_id` and `portfolio_id(s)` the older spellings the forms still read.
SCOPE_FIELDS = frozenset({
    'product_id', 'product_type_id', 'environment_id', 'project_id', 'target_project_id',
    'product_ids', 'product_type_ids', 'project_ids', 'environment_ids',
    'prod_type_id', 'portfolio_id', 'portfolio_ids',
    'product', 'project', 'environment',
})

#: (template, field) -> why a hand-written select stays. Each is a follow-up of SELECTOR-STD-01 (plan: İlerleme, P11)
#: unless the reason says the control is not a scope picker at all.
ALLOWED_SELECTS = {
    ('templates/renovate.html', 'project'):
        'F10: the choices are repository slugs of the visible updates, not Products or Projects of ours; a GET filter '
        'with no options_for class and no id to check.',
}

#: (template, macro) -> why a macro of the template's own that draws a scope choice stays.
ALLOWED_MACROS = {}

#: A macro of this kind is a second way of drawing a scope choice.
SCOPE_MACRO_NAME = re.compile(
    r'(?i)(product|project|environment|portfolio|scope|target)\w*(select|picker|chooser|filter)'
    r'|(select|pick|choose)\w*(product|project|environment|portfolio|scope)')
#: The sanctioned macro, defined once, in the component library.
SANCTIONED_MACRO = ('templates/partials/components.html', 'scope_select')
#: Retired macros: a call is a regression even when the definition is gone from where it was.
RETIRED_MACROS = ('product_project_filter', 'scope_picker')

_JINJA_COMMENT = re.compile(r'\{#.*?#\}', re.DOTALL)
#: `<select ...>` where a Jinja tag inside the tag (`{% if a > b %}`) does not end it.
_SELECT = re.compile(r'<select\b((?:[^>{]|\{[%{#].*?[%}#]\})*)>', re.DOTALL)
_NAME = re.compile(r'''(?<![\w-])name\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))''')
_MACRO = re.compile(r'\{%-?\s*macro\s+(\w+)')
_CALL = re.compile(r'(?<!\w)(\w+)\s*\(')


def _strip_comments(source):
    """Jinja comments keep their line count, so a reported line is the file's line."""
    return _JINJA_COMMENT.sub(lambda m: '\n' * m.group(0).count('\n'), source)


def hand_written_selects(source):
    """[(line, name)] of every `<select>` with a literal scope field name."""
    source = _strip_comments(source)
    found = []
    for match in _SELECT.finditer(source):
        named = _NAME.search(match.group(1))
        if not named:
            continue
        name = named.group(1) or named.group(2) or named.group(3)
        if name in SCOPE_FIELDS:
            found.append((source.count('\n', 0, match.start()) + 1, name))
    return found


def own_scope_macros(source):
    """[(line, macro)] of macros defined in the template whose name draws a scope choice."""
    source = _strip_comments(source)
    return [(source.count('\n', 0, m.start()) + 1, m.group(1)) for m in _MACRO.finditer(source)
            if SCOPE_MACRO_NAME.search(m.group(1))]


def retired_calls(source):
    source = _strip_comments(source)
    return [(source.count('\n', 0, m.start()) + 1, m.group(1)) for m in _CALL.finditer(source)
            if m.group(1) in RETIRED_MACROS]


def templates():
    for path in sorted(TEMPLATES.rglob('*.html')):
        yield path.relative_to(ROOT).as_posix(), path.read_text(encoding='utf-8')


SELECT_MESSAGE = (
    '{path}:{line}: a hand-written <select name="{name}"> is a Product / Project / Environment choice written outside '
    'the standard. Draw it with ui.scope_select over options_for(user, action, ...) (options_from_rows for the '
    "page's own rows), register it in SCOPE_PICKERS with an adapter in tests/test_scope_pickers_option_sets.py, and "
    'run require_offered in the POST before it writes (the frontend rule). If it is truly not a scope '
    'picker, add (template, field) to ALLOWED_SELECTS in tests/test_selector_standard_lint.py with the reason.')
MACRO_MESSAGE = (
    '{path}:{line}: macro {name} draws a scope choice of its own. Use ui.scope_select (partials/components.html) '
    'instead of a second macro; if the control cannot be drawn by it yet, add (template, macro) to ALLOWED_MACROS in '
    'tests/test_selector_standard_lint.py with the reason and list the follow-up in the plan.')
RETIRED_MESSAGE = (
    '{path}:{line}: {name}() is a retired scope picker macro. Use ui.scope_select (the frontend rule).')


class SelectorStandardLintTests(unittest.TestCase):

    def test_no_scope_select_is_written_by_hand_outside_the_allowlist(self):
        problems = []
        for path, source in templates():
            for line, name in hand_written_selects(source):
                if (path, name) not in ALLOWED_SELECTS:
                    problems.append(SELECT_MESSAGE.format(path=path, line=line, name=name))
        self.assertEqual(problems, [], '\n' + '\n'.join(problems))

    def test_no_second_macro_draws_a_scope_choice(self):
        problems = []
        for path, source in templates():
            for line, name in own_scope_macros(source):
                if (path, name) == SANCTIONED_MACRO or (path, name) in ALLOWED_MACROS:
                    continue
                problems.append(MACRO_MESSAGE.format(path=path, line=line, name=name))
            for line, name in retired_calls(source):
                if name not in {macro for _tpl, macro in ALLOWED_MACROS}:
                    problems.append(RETIRED_MESSAGE.format(path=path, line=line, name=name))
        self.assertEqual(problems, [], '\n' + '\n'.join(problems))

    def test_the_sanctioned_macro_exists(self):
        path, name = SANCTIONED_MACRO
        self.assertIn(name, [macro for _line, macro in own_scope_macros((ROOT / path).read_text(encoding='utf-8'))])

    def test_every_allowlist_entry_still_matches_something(self):
        found_selects, found_macros = set(), set()
        for path, source in templates():
            found_selects.update((path, name) for _line, name in hand_written_selects(source))
            found_macros.update((path, name) for _line, name in own_scope_macros(source))
        stale = [entry for entry in ALLOWED_SELECTS if entry not in found_selects]
        stale += [entry for entry in ALLOWED_MACROS if entry not in found_macros]
        self.assertEqual(stale, [], f'{stale}: allowlisted but no longer in the template; delete the entry')

    def test_every_allowlist_entry_has_a_reason(self):
        for entry, reason in {**ALLOWED_SELECTS, **ALLOWED_MACROS}.items():
            self.assertGreater(len(reason.strip()), 20, f'{entry} needs a reason')

    # -- the rule itself, on small sources ----------------------------------------------------------------------

    def test_the_rule_finds_a_hand_written_scope_select(self):
        source = '<div>\n<select class="form-select" name="product_id">\n<option></option></select></div>'
        self.assertEqual(hand_written_selects(source), [(2, 'product_id')])
        self.assertEqual(hand_written_selects("<select id=x name='environment_id'>"), [(1, 'environment_id')])
        self.assertEqual(hand_written_selects('<select name=project_ids multiple>'), [(1, 'project_ids')])

    def test_the_rule_reads_through_a_jinja_tag_inside_the_select_tag(self):
        source = '<select {% if a > b %}disabled{% endif %} name="product_type_id">'
        self.assertEqual(hand_written_selects(source), [(1, 'product_type_id')])

    def test_the_rule_ignores_other_selects_comments_and_the_macro_output(self):
        self.assertEqual(hand_written_selects('<select name="severity"><select name="environment_type">'), [])
        self.assertEqual(hand_written_selects('<select name="{{ c.name }}" id="x">'), [])
        self.assertEqual(hand_written_selects('{# <select name="product_id"> #}'), [])
        self.assertEqual(hand_written_selects('{{ ui.scope_select(options, name="product_id") }}'), [])

    def test_the_rule_finds_a_second_scope_macro_and_a_retired_call(self):
        source = '{% macro project_picker(items) %}x{% endmacro %}\n{% macro render_row() %}y{% endmacro %}'
        self.assertEqual(own_scope_macros(source), [(1, 'project_picker')])
        self.assertEqual(own_scope_macros('{% macro product_project_filter(a) %}'), [(1, 'product_project_filter')])
        self.assertEqual(own_scope_macros('{% macro scope_cell(a) %}{% macro scope_chips(b) %}'), [])
        self.assertEqual(retired_calls('{{ ui.product_project_filter(a) }}\n{{ scope_picker(x) }}'),
                         [(1, 'product_project_filter'), (2, 'scope_picker')])


if __name__ == '__main__':
    unittest.main()
