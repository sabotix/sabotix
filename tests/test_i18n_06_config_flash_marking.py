"""I18N-06 part 6a: every message routes/config.py shows a person goes through gettext/ngettext.

Same static check as tests/test_i18n_06_flash_marking.py (I18N-06 part 1a), for routes/config.py, and extended to
the two other ways this file answers a person: `internal_error_flash(tag, exc, message)` and the `error` / `message`
/ `detail` fields of a UI endpoint's JSON. A text built elsewhere is allowed only by name below, with where it is
marked. This check cannot follow a variable to where it was built, so the names stay listed after part 6b marked the
services; tests/test_i18n_06_config_service_messages.py checks those services.
"""
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATH = 'routes/config.py'

#: source text of a message argument allowed without gettext here, and where it is marked (or why it is not).
ALLOWED_UNMARKED = {
    'problem',            # _grade_value_problem() in this file
    'validation_error',   # _validated_notification_form() in this file; package_registry_service (6b)
    'message',            # audit_log_service.read_audit_filters (6b); report_service.send_weekly_report (I18N-07)
    'error',              # scanner_catalog_service.validate_entry (6b)
    'threshold_error',    # priority_service.validate_risk_thresholds (6b)
    'msg',                # vuln_intel_service.trigger_async_advisory_fetch (6b)
    'str(e)',             # parsers' ParseError: stays English, the parsers answer the API with the same text
    'success_message',    # _cpe_mapping_write(): each CPE-02 part 14 route passes gettext('Mapping …') in this file
    'fetch_failed',       # discover_projects() in this file: gettext('Could not fetch the repositories from …') (INTG-04 B)
    'lookup_failed',      # discover_projects() in this file: gettext('Could not look the … up on …') (DISC-02-F1)
    "' '.join([text, *exc.detail])",  # approve_runner_image(): `text` is gettext (_runner_image_refusal); `detail` are the
    # settings registry's own sentences, marked in the service (INT-09 part 7)
    'form_error',         # _parse_engine_form() and _parse_project_form() in this file: each refusal is gettext (FORM-BOUNDS)
    'refusal_sentence',   # _project_move_refusal() in this file: both sentences are gettext (ACCESS-S1, R1)
}
#: calls whose result is a message built for the person elsewhere (utils/errors belongs to I18N-06 part 3);
#: `user_message` is a LocalizedError's text in the request's language (I18N-09: AdminInputError);
#: `refusal_text` is licence_service.REFUSAL_TEXTS, one lazy_gettext sentence per refusal reason (INT-03 part 2).
ALLOWED_CALLS = {'describe_connection_failure', 'user_message', 'refusal_text',
                 '_engine_name_taken_message',  # gettext in routes/config.py (engine name uniqueness)
                 '_project_name_taken_message',  # gettext in routes/config.py (PROJECT-FORM-BOUNDS: Project name uniqueness)
                 '_product_name_taken_message',  # gettext in routes/config.py (Product name uniqueness, New Product)
                 '_sla_days_refusal',  # gettext in routes/config.py (SLA-DAYS-BOUNDS: one sentence for all SLA write paths)
                 'secret_unreadable_message',  # gettext in services/settings_service.py (SEC-24: one fixed sentence)
                 'sealed_marker_message'}  # gettext in services/settings_service.py (SEC-24: a typed value with the marker)
MARKERS = {'gettext', 'ngettext', 'pgettext'}
MESSAGE_KEYS = {'error', 'message', 'detail', 'msg'}


def _marked(node, source):
    if isinstance(node, ast.Call):
        name = getattr(node.func, 'id', None) or getattr(node.func, 'attr', None)
        if name in MARKERS or name in ALLOWED_CALLS:
            return True
        if name == 'Markup' and node.args:
            return _marked(node.args[0], source)
    if isinstance(node, ast.IfExp):
        return _marked(node.body, source) and _marked(node.orelse, source)
    if isinstance(node, ast.BoolOp):
        return all(_marked(v, source) for v in node.values)
    return ast.get_source_segment(source, node) in ALLOWED_UNMARKED


def _messages(tree):
    """(line, kind, node) for every message argument a person reads."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, 'id', None)
        if name == 'flash' and node.args:
            yield node.lineno, 'flash', node.args[0]
        elif name == 'internal_error_flash' and len(node.args) >= 3:
            yield node.lineno, 'internal_error_flash', node.args[2]
        elif name == 'jsonify':
            for arg in node.args:
                if isinstance(arg, ast.Dict):
                    for key, value in zip(arg.keys, arg.values):
                        if isinstance(key, ast.Constant) and key.value in MESSAGE_KEYS:
                            yield value.lineno, 'jsonify', value


def _unmarked(path):
    source = (ROOT / path).read_text(encoding='utf-8')
    tree = ast.parse(source)
    return [(line, kind, ast.get_source_segment(source, node)[:80]) for line, kind, node in _messages(tree)
            if not _marked(node, source)]


def test_every_message_is_marked_for_translation():
    assert _unmarked(PATH) == []


def test_the_check_catches_each_way_a_message_leaves(tmp_path, monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], 'ROOT', tmp_path)
    (tmp_path / 'x.py').write_text(
        'flash("Saved.", "success")\n'
        'flash(f"Hi {n}")\n'
        'flash(gettext("Ok."))\n'
        'internal_error_flash("T", e, "Failed.")\n'
        'jsonify({"success": False, "error": "Nope."})\n'
        'jsonify({"message": gettext("Fine.")})\n')
    assert [line for line, _, _ in _unmarked('x.py')] == [1, 2, 4, 5]


def test_gettext_is_not_imported_inside_a_function():
    """A function-local `from flask_babel import gettext` makes `gettext` local to the whole function (part 1a found
    one raising UnboundLocalError); discover_projects imported it as `_`, which docs/i18n.md forbids too."""
    tree = ast.parse((ROOT / PATH).read_text(encoding='utf-8'))
    local = [node.lineno for fn in ast.walk(tree) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
             for node in ast.walk(fn) if isinstance(node, ast.ImportFrom) and node.module == 'flask_babel']
    assert local == []


def test_no_turkish_literal_is_left_in_the_source():
    """The scan stream adoption flashes were written in Turkish, so an English reader saw Turkish (I18N-06 part 6a).
    Source text is English; Turkish comes from the catalog."""
    text = (ROOT / PATH).read_text(encoding='utf-8')
    lines = [n for n, line in enumerate(text.splitlines(), 1)
             if any(ch in line for ch in 'çğıöşüÇĞİÖŞÜ') and not line.lstrip().startswith('#')]
    assert lines == []


def test_a_percent_is_doubled_only_when_the_message_is_formatted():
    """Python `gettext()` formats only when it gets variables, so `100%%` without them reaches the page as `100%%`
    (Jinja's newstyle `_()` always formats, which is why templates double it)."""
    tree = ast.parse((ROOT / PATH).read_text(encoding='utf-8'))
    wrong = [node.lineno for node in ast.walk(tree)
             if isinstance(node, ast.Call) and getattr(node.func, 'id', None) == 'gettext' and not node.keywords
             and node.args and isinstance(node.args[0], ast.Constant) and '%%' in node.args[0].value]
    assert wrong == []


def test_no_translated_text_reaches_an_audit_row():
    """Audit detail is stored and stays English. A value built with gettext in the same function (or a lazy hint
    constant) must not flow into log_action; the registry test once put its translated suffix there."""
    translators = MARKERS | {'lazy_gettext'}
    tree = ast.parse((ROOT / PATH).read_text(encoding='utf-8'))

    def translates(node):
        return any(isinstance(sub, ast.Call) and getattr(sub.func, 'id', None) in translators for sub in ast.walk(node))

    leaks = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        translated = {'_EPSS_UPLOAD_HINT', '_KEV_UPLOAD_HINT', '_ADVISORY_UPLOAD_HINT'}
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and translates(node.value):
                translated |= {sub.id for target in node.targets for sub in ast.walk(target) if isinstance(sub, ast.Name)}
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and getattr(node.func, 'id', None) == 'log_action':
                names = {sub.id for sub in ast.walk(node) if isinstance(sub, ast.Name)}
                if translates(node) or names & translated:
                    leaks.append((fn.name, node.lineno, sorted(names & translated)))
    assert leaks == []
