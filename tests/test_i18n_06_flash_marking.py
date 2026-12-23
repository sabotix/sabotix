"""I18N-06: every flash() in the covered route files goes through gettext/ngettext.

Static check over the source (ast), so a new literal or f-string flash fails the suite even before the Turkish
catalog has its translation (I18N-08). A flash that shows text built elsewhere (a service's returned message, an
exception) is allowed only by name below; part 1b of I18N-06 marks those services and removes them from the list.
"""
import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

#: file -> source text of a first argument that is text built elsewhere. Each is translated where it is built
#: (I18N-06 part 1b): local gettext for `msg`/`success_msg`, the services' StateMessage and gettext'd returns for
#: `msg`/`message`, RelocationError's gettext'd text for `str(exc)`, gettext'd capability reasons for `.reason`.
ALLOWED_UNMARKED = {
    'routes/projects.py': {
        'msg', 'message', 'success_msg',
        'str(exc)',
        'decision.reason', 'agree_fp.reason',
        'form_error',                                   # _manual_finding_form_error(): each refusal is gettext (FORM-BOUNDS)
        'date_refusal',                                 # _read_ra_expiry()/_read_fp_review_date(): each refusal is gettext (RA-DATE-PARSE)
    },
    'routes/dashboard.py': {
        'str(exc)',                                     # review_case_service.ReviewCaseError, gettext'd where raised
    },
}
#: `user_message`: a LocalizedError's text in the request's language (I18N-09).
#: The `routes/projects.py` helpers return one gettext/ngettext sentence per case (I18N-06, I18N-09).
MARKERS = {'gettext', 'ngettext', 'pgettext', 'user_message', '_status_changed_message', '_classified_message',
           '_bulk_note_required_message', '_bulk_applied_message', '_export_too_large_message',
           '_export_too_large_page_message',
           'sealed_marker_message'}     # gettext in services/settings_service.py (SEC-24: one fixed sentence)


def _marked(node, allowed, source):
    if isinstance(node, ast.Call):
        name = getattr(node.func, 'id', None) or getattr(node.func, 'attr', None)
        if name in MARKERS:
            return True
        if name == 'Markup' and node.args:
            return _marked(node.args[0], allowed, source)
    if isinstance(node, ast.IfExp):
        return _marked(node.body, allowed, source) and _marked(node.orelse, allowed, source)
    if isinstance(node, ast.BoolOp):
        return all(_marked(v, allowed, source) for v in node.values)
    return ast.get_source_segment(source, node) in allowed


def _unmarked_flashes(path):
    source = (ROOT / path).read_text(encoding='utf-8')
    allowed = ALLOWED_UNMARKED.get(path, set())
    found = []
    for node in ast.walk(ast.parse(source)):
        if (isinstance(node, ast.Call) and getattr(node.func, 'id', None) == 'flash' and node.args
                and not _marked(node.args[0], allowed, source)):
            found.append((node.lineno, ast.get_source_segment(source, node.args[0])[:80]))
    return found


@pytest.mark.parametrize('path', sorted(ALLOWED_UNMARKED))
def test_every_flash_is_marked_for_translation(path):
    assert _unmarked_flashes(path) == []


def test_the_check_catches_a_literal_and_an_f_string(tmp_path, monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], 'ROOT', tmp_path)
    (tmp_path / 'x.py').write_text('flash("Saved.", "success")\nflash(f"Hi {n}")\nflash(gettext("Ok."))\n')
    assert [line for line, _ in _unmarked_flashes('x.py')] == [1, 2]


@pytest.mark.parametrize('path', sorted(ALLOWED_UNMARKED))
def test_gettext_is_not_imported_inside_a_function(path):
    """A function-local `from flask_babel import gettext` makes `gettext` local to the whole function, so a call
    above the import raises UnboundLocalError; project_page did exactly that once the module imported it too."""
    tree = ast.parse((ROOT / path).read_text(encoding='utf-8'))
    local = [node.lineno for fn in ast.walk(tree) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
             for node in ast.walk(fn) if isinstance(node, ast.ImportFrom) and node.module == 'flask_babel']
    assert local == []
