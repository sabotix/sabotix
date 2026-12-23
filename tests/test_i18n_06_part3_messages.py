"""I18N-06 part 3: manual scan, team, note, branding and preference messages go through the catalog.

- Every flash() in the part-3 route files is marked (same ast check as test_i18n_06_flash_marking); a flash of an
  exception's text is allowed only where the text is a service message that also reaches the API or the database,
  which stays English by the plan's rule (listed in the evidence).
- No function in those files imports flask_babel locally (the UnboundLocalError trap of part 1a).
- Scan readiness labels, details and remediations are marked: with gettext replaced by a visible marker every text
  comes back marked, so none is a bare English literal.
- Manual scan status labels are lazy and resolve to English outside a Turkish request.
"""
import ast
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from tests.test_i18n_06_flash_marking import _marked

ROOT = Path(__file__).resolve().parent.parent

#: file -> first-argument source allowed without gettext, and why.
PART3_FILES = {
    'routes/manual_scans.py': set(),            # the scan errors show exc.user_message() (I18N-09)
    'routes/teams.py': set(),
    'routes/notes.py': set(),
    'routes/branding.py': {'str(e)'},           # BrandingValidationError, gettext'd where raised
    'routes/preferences.py': set(),
    'utils/auth.py': set(),
    'utils/errors.py': set(),
}


@pytest.mark.parametrize('path', sorted(PART3_FILES))
def test_every_flash_is_marked(path):
    source = (ROOT / path).read_text(encoding='utf-8')
    unmarked = [(n.lineno, ast.get_source_segment(source, n.args[0])[:80])
                for n in ast.walk(ast.parse(source))
                if isinstance(n, ast.Call) and getattr(n.func, 'id', None) == 'flash' and n.args
                and not _marked(n.args[0], PART3_FILES[path], source)]
    assert unmarked == []


@pytest.mark.parametrize('path', sorted(PART3_FILES))
def test_no_function_imports_flask_babel(path):
    tree = ast.parse((ROOT / path).read_text(encoding='utf-8'))
    local = [node.lineno for fn in ast.walk(tree) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
             for node in ast.walk(fn) if isinstance(node, ast.ImportFrom) and node.module == 'flask_babel'
             and any(a.name in ('gettext', 'ngettext') for a in node.names)]
    assert local == []


def test_no_gettext_alias_as_underscore():
    for path in PART3_FILES:
        tree = ast.parse((ROOT / path).read_text(encoding='utf-8'))
        aliases = [a.asname for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module == 'flask_babel'
                   for a in n.names if a.asname == '_']
        assert aliases == [], path


def test_readiness_texts_are_marked():
    from services import scan_readiness_service as readiness

    marker = lambda s, **kw: '«' + (s % kw if kw else s) + '»'
    settings = MagicMock(enabled=False, namespace='scans')
    settings._get.return_value = ''
    with patch.object(readiness, 'gettext', marker, create=True), \
         patch.object(readiness.k8s, 'agent_image', return_value='img@sha256:' + '0' * 64), \
         patch.object(readiness.k8s, 'default_client', return_value=None):
        result = readiness.check_readiness(MagicMock(), settings=settings)
    texts = [row[k] for row in result['checks'] for k in ('label', 'detail', 'remediation') if row.get(k)]
    assert texts and all(t.startswith('«') and t.endswith('»') for t in texts), texts


def test_status_labels_are_lazy_and_english_outside_a_request():
    from services import manual_scan_service as ms
    assert type(ms.STATUS_LABELS[ms.QUEUED]).__name__ == 'LazyString'
    assert str(ms.STATUS_LABELS[ms.TIMED_OUT]) == 'Timed out'


def test_every_recipient_role_the_services_build_has_a_label():
    """notification_service and analytics build these raw values; the e-mails show them via enum_label."""
    from services.locale_service import ENUM_LABELS
    built = {'Product Manager', 'Technical Contact', 'Product Manager & Technical Contact', 'Extra Recipient'}
    built |= {f"Product {level.capitalize()}" for level in ('owner', 'maintainer', 'developer', 'viewer')}
    assert built <= set(ENUM_LABELS['recipient_role'])


@pytest.mark.parametrize('name', ['scan_notification', 'sla_breach_digest', 'stale_warning', 'no_fix_digest'])
def test_emails_show_the_recipient_role_through_its_label(name):
    source = (ROOT / 'templates' / 'email' / f'{name}.html').read_text(encoding='utf-8')
    assert "u.role|enum_label('recipient_role')" in source
    assert '({{ u.role }})' not in source


def test_no_page_error_text_is_an_f_string():
    """`preview_error = f'Could not build the scan preview …'` was shown on the run form but, not being a flash, was
    missed by the flash check. A `*_error` variable in these routes holds text for the page."""
    found = []
    for path in PART3_FILES:
        source = (ROOT / path).read_text(encoding='utf-8')
        for node in ast.walk(ast.parse(source)):
            if (isinstance(node, ast.Assign) and isinstance(node.value, ast.JoinedStr)
                    and any(isinstance(t, ast.Name) and t.id.endswith('_error') for t in node.targets)):
                found.append((path, node.lineno))
    assert found == []
