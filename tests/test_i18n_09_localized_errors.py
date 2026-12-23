"""I18N-09 A1: scan and admin refusals carry an English msgid and its values (utils/errors.LocalizedError).

The same refusal reaches a page, an API response, a log and a stored scan error. `str(exc)` is the English
sentence for all but the page, unchanged byte for byte; a page shows `exc.user_message()` in the request's
language. Checked here:
- every raise of these classes passes an `N_('…')` literal (extractable, no f-string or concatenation);
- the classes are LocalizedErrors and keep their bases (ValueError) and `http_status`;
- `str()` is English inside a Turkish request, `user_message()` is translated;
- the page handlers show `user_message()`, the API handlers `str()`.
"""
import ast
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
SOURCES = ('app.py', 'routes', 'services', 'utils')
LOCALIZED = {'ManualScanError', 'ManualScanDisabled', 'ManualScanConflict', 'ManualScanNotFound', 'ScopeError',
             'ScmTargetError', 'CallbackRejected', 'CallbackUnauthorized', 'ScmLookupError', 'AdminInputError'}
#: (file, first-argument source) raised without an N_ literal, and why.
ALLOWED_ARGS = {
    ('services/manual_scan_scm_service.py', 'warning[0]'): "_scope_warning_message's N_ msgid, **warning[1]",
    # MS-07C: one long msgid, defined once with N_ in manual_scan_service (so it is extracted), raised by the queue-time
    # check and by the dispatch-time check; the 07C tests pin `exc.msgid` to that constant. Copying the sentence into
    # each raise would give three texts to keep identical.
    ('services/manual_scan_service.py', 'IMAGE_REGISTRY_WITH_BUILD_SANDBOX'): 'the N_ constant above its definition',
    ('services/k8s_scan_job_service.py', 'ms.IMAGE_REGISTRY_WITH_BUILD_SANDBOX'): 'the same constant, at dispatch',
    ('services/manual_scan_scm_service.py', 'ms.IMAGE_REGISTRY_WITH_BUILD_SANDBOX'): 'the same constant, at the scope check',
    # MS-07N: the same shape for the sentence of a scan refused because the intel feed is on and no NuGet feed profile
    # exists (K4 a): defined once with N_ in manual_scan_service, raised by the queue-time and the dispatch-time check.
    ('services/manual_scan_service.py', 'NUGET_FEED_PROFILE_MISSING'): 'the N_ constant above its definition',
    ('services/k8s_scan_job_service.py', 'ms.NUGET_FEED_PROFILE_MISSING'): 'the same constant, at dispatch',
    # MS-GRYPE-01: the offline refusal sentence, defined once with N_ in manual_scan_service (so it is extracted), shown by the
    # Run scan form and the readiness row and raised when the scan is queued and when its Job is built.
    ('services/manual_scan_service.py', 'GRYPE_OFFLINE_REFUSAL'): 'the N_ constant above its definition',
    # MS-07C-SEL: the registry login refusals, each defined once with N_ in manual_scan_service (so it is extracted) and
    # pinned by `exc.msgid` in tests/test_ms_07c_sel_registry_choice.py; the queue, the definition run and the
    # dispatcher raise them.
    ('services/manual_scan_service.py', 'IMAGE_REGISTRY_CHOICE_NEEDED'): 'the N_ constant above its definition',
    ('services/manual_scan_service.py', 'IMAGE_REGISTRY_CHOICE_REFUSED'): 'the N_ constant above its definition',
    ('services/manual_scan_service.py', 'IMAGE_REGISTRY_DEFINITION_REFUSED'): 'the N_ constant above its definition',
    ('services/manual_scan_scm_service.py', 'ms.IMAGE_REGISTRY_CHOICE_INVALID'): 'the N_ constant, at the queue',
    ('services/manual_scan_scm_service.py', 'ms.IMAGE_REGISTRY_DEFINITION_KEEPS_LOGIN'): 'the N_ constant, at the queue',
    ('services/scan_runner_service.py', 'ms.IMAGE_REGISTRY_NOT_FOR_PROJECT'): 'the N_ constant, at dispatch',
}
#: Handlers whose text goes to a page, and those whose text goes to a machine (English).
PAGE_FILES = ('routes/manual_scans.py', 'routes/config.py', 'services/scan_readiness_service.py')
API_FILES = ('routes/api.py', 'routes/api_v2.py', 'routes/api_v3.py')


def _files():
    for source in SOURCES:
        path = ROOT / source
        yield from ([path] if path.is_file() else sorted(path.rglob('*.py')))


def _call_name(node):
    return getattr(node.func, 'id', None) or getattr(node.func, 'attr', None)


def test_every_raise_passes_an_n_literal():
    found = []
    for path in _files():
        rel = path.relative_to(ROOT).as_posix()
        source = path.read_text(encoding='utf-8')
        for node in ast.walk(ast.parse(source)):
            if not (isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call)
                    and _call_name(node.exc) in LOCALIZED):
                continue
            args = node.exc.args
            first = args[0] if args else None
            ok = (len(args) == 1 and isinstance(first, ast.Call) and _call_name(first) == 'N_'
                  and len(first.args) == 1 and isinstance(first.args[0], ast.Constant)
                  and isinstance(first.args[0].value, str))
            if not ok and (rel, ast.get_source_segment(source, first) if first else '') not in ALLOWED_ARGS:
                found.append((rel, node.lineno, ast.get_source_segment(source, node.exc)[:80]))
    assert found == []


def test_the_classes_are_localized_errors():
    from services import manual_scan_service as ms
    from services.manual_scan_scm_service import ScmLookupError
    from services.project_policy_service import ProjectExcludedError
    from utils.errors import AdminInputError, LocalizedError
    for cls in (ms.ManualScanError, ms.ManualScanDisabled, ms.ManualScanConflict, ms.ManualScanNotFound,
                ms.ScopeError, ms.ScmTargetError, ms.CallbackRejected, ms.CallbackUnauthorized, ScmLookupError,
                AdminInputError, ProjectExcludedError):
        assert issubclass(cls, LocalizedError), cls
    assert issubclass(AdminInputError, ValueError) and issubclass(ProjectExcludedError, ValueError)
    assert (ms.ScopeError.http_status, ScmLookupError.http_status, ProjectExcludedError.http_status) == (422, 502, 403)


@pytest.fixture
def turkish_request():
    """A Turkish request with gettext marking what it translates, since the catalog gets these msgids in I18N-08."""
    from flask import Flask
    from flask_babel import Babel, force_locale, get_locale
    from utils import errors

    def gettext(s, **kw):
        text = s % kw if kw else s
        return '«' + text + '»' if str(get_locale()) == 'tr' else text

    app = Flask(__name__)
    Babel(app)
    with patch.object(errors, 'gettext', gettext), app.test_request_context(), force_locale('tr'):
        yield


def test_str_is_english_and_the_page_text_is_translated(turkish_request):
    from services import manual_scan_service as ms
    with pytest.raises(ms.ScopeError) as raised:
        ms.validate_ref('-' + 'x' * 10)
    exc = raised.value
    assert str(exc) == "Ref may not start with \"-\" or \"/\": '-xxxxxxxxxx'"
    assert exc.user_message() == "«Ref may not start with \"-\" or \"/\": '-xxxxxxxxxx'»"
    assert exc.i18n == {'msgid': 'Ref may not start with "-" or "/": %(candidate)r', 'params': {'candidate': '-xxxxxxxxxx'}}


def test_a_message_without_values_is_not_formatted(turkish_request):
    from utils.errors import AdminInputError, N_
    exc = AdminInputError(N_('Invalid stream identifier.'))
    assert (str(exc), exc.user_message()) == ('Invalid stream identifier.', '«Invalid stream identifier.»')


def test_project_excluded_error_keeps_its_english(turkish_request):
    from services.project_policy_service import ProjectExcludedError, ProjectExclusionVerdict
    verdict = ProjectExclusionVerdict(is_excluded=True, reason_code='portfolio_excluded', reason_detail='',
                                      canonical_project_name='contoso-engine', effective_portfolio_name='contoso')
    exc = ProjectExcludedError(verdict)
    english = ("Project 'contoso-engine' is excluded from scan intake by policy (portfolio: 'contoso', "
               "reason: portfolio_excluded).")
    assert str(exc) == exc.message == exc.to_dict()['detail'] == english
    assert exc.user_message() == '«' + english + '»'


def _handler_texts(path):
    """(line, source) of every str(<name>) / <name>.user_message() inside a handler catching these classes."""
    source = (ROOT / path).read_text(encoding='utf-8')
    names = LOCALIZED | {'ProjectExcludedError'}
    out = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.ExceptHandler) or node.name is None or node.type is None:
            continue
        caught = {n.attr if isinstance(n, ast.Attribute) else getattr(n, 'id', None) for n in ast.walk(node.type)}
        if not caught & names:
            continue
        for inner in ast.walk(node):
            if isinstance(inner, ast.Call):
                if (_call_name(inner) == 'str' and inner.args and isinstance(inner.args[0], ast.Name)
                        and inner.args[0].id == node.name):
                    out.append(('str', inner.lineno))
                elif (_call_name(inner) == 'user_message' and isinstance(inner.func, ast.Attribute)
                      and getattr(inner.func.value, 'id', None) == node.name):
                    out.append(('user_message', inner.lineno))
    return out


@pytest.mark.parametrize('path', PAGE_FILES)
def test_page_handlers_show_the_translated_text(path):
    texts = _handler_texts(path)
    assert [line for kind, line in texts if kind == 'str'] == []
    assert any(kind == 'user_message' for kind, _ in texts)


@pytest.mark.parametrize('path', API_FILES)
def test_api_handlers_keep_the_english(path):
    assert [line for kind, line in _handler_texts(path) if kind == 'user_message'] == []
