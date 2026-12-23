"""I18N-06 part 1b: service messages shown on the project and finding pages are translated, and nothing branches on
their text.

- finding_state_service returns a StateMessage: text in the viewer's language plus a machine `.code`; routes pick
  the flash category from the code, never from the words (a translated "bulunamadı" would not contain "not found").
- The API is always English: `select_locale` answers `en` for the API blueprints whatever the default or the user's
  choice, so a gettext'd service message reaching an API response stays English.
- A RelocationError never carries a database error's text (SEC-10).
"""
import ast
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent


def test_no_route_branches_on_the_text_of_a_message():
    """`"not found" in msg` and the like: a string literal tested against a message variable."""
    source = (ROOT / 'routes/projects.py').read_text(encoding='utf-8')
    found = []
    for node in ast.walk(ast.parse(source)):
        if (isinstance(node, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops)
                and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str)
                and any(isinstance(c, ast.Name) and c.id in ('msg', 'message', 'err', 'error', 'reason')
                        for c in node.comparators)):
            found.append((node.lineno, ast.get_source_segment(source, node)))
    assert found == []


@pytest.fixture
def app():
    pg_support.reset_schema()
    from app import create_app
    application = create_app()
    application.config['TESTING'] = True
    with application.app_context():
        yield application
        from models import db
        db.session.remove()


def test_state_messages_carry_a_code(app):
    from models import db
    from services.finding_state_service import (StateMessage, remove_finding_from_false_positive,
                                                remove_finding_from_risk_acceptance)
    from utils.audit import system_actor
    actor = system_actor('i18n06-test')

    ok, msg = remove_finding_from_risk_acceptance(db.session, 999999, 1, actor=actor)
    assert (ok, type(msg), msg.code) == (False, StateMessage, 'not_found')
    assert msg == 'Risk Acceptance #999999 not found.'   # English outside a Turkish request

    ok, msg = remove_finding_from_false_positive(db.session, 999999, 1, actor=actor)
    assert (ok, msg.code) == (False, 'not_found')


def _in_request(app, path, fn, method='GET'):
    """`fn()` inside a request for `path`, with Flask-Babel's locale cache (on `g`) cleared as a new request has it."""
    from flask import g
    with app.test_request_context(path, method=method):
        g.pop('_flask_babel', None)
        return fn()


def test_the_api_is_english_while_the_interface_follows_the_default(app):
    from flask_babel import get_locale, gettext
    from services.branding_service import BrandingService
    app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'tr')
    BrandingService.invalidate_cache()
    try:
        locale = lambda: str(get_locale())
        assert _in_request(app, '/findings', locale) == 'tr'
        assert _in_request(app, '/api/v1/products', locale) == 'en'
        assert _in_request(app, '/api/v2/products/', locale) == 'en'
        assert _in_request(app, '/api/v3/import-scan/', locale, method='POST') == 'en'
        # A marked service message therefore reaches an API response in English.
        assert _in_request(app, '/api/v2/products/', lambda: gettext('Save')) == 'Save'
        assert _in_request(app, '/findings', lambda: gettext('Save')) == 'Kaydet'
    finally:
        app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'en')
        BrandingService.invalidate_cache()


def test_a_relocation_error_never_carries_the_database_error(app):
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from services import sast_decision_service

    finding = SimpleNamespace(id=1, false_p=True, sast_relocation_blocked=None, sast_identity='x', line=3)
    leaked = 'Database commit failed: FATAL password authentication failed for user "secops"'
    with patch.object(sast_decision_service, 'relocation', return_value=SimpleNamespace(test_import_id=7)), \
         patch('services.finding_state_service.live_false_positive_bundles', return_value=[]), \
         patch('services.finding_state_service.transition_finding_status', return_value=(False, leaked)):
        with pytest.raises(sast_decision_service.RelocationError) as raised:
            sast_decision_service.reject_relocation(MagicMock(), finding, actor=None,
                                                    actor_email='a@b', actor_name='A')
    assert str(raised.value) == 'The false positive could not be withdrawn.'
