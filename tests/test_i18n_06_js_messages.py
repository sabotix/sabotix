"""I18N-06 part 5: JavaScript text comes from the server's catalog through SecOps.t.

- Every key static/js/secops.js and charts.js ask for exists in locale_service.js_messages(), and no key there is
  unused (a plural counts through key_one/key_other).
- base.html renders the messages as JSON in <script id="i18nMessages">; |tojson escapes `</script>`, so a message
  cannot end the block.
- The messages follow the request's language.

There is no JavaScript test runner in this repository; SecOps.t itself (placeholders, plural choice, one warning per
missing key) was checked in a browser, see the evidence.
"""
import json
import os
import re
from pathlib import Path
from unittest.mock import patch

import pytest

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent
JS_FILES = ('static/js/secops.js', 'static/js/charts.js')
CALL = re.compile(r"\b(?:t|secopsT|tr)\(\s*'([a-z_]+\.[a-z_.]+)'")
#: Keys a script builds at run time ('severity.' + s in severityLabel), so they never appear literally. The scan page's
#: rail asks for `scan.live.state_<state>` for each of the six stage states.
DYNAMIC = {'severity.info'} | {f'scan.live.state_{s}' for s in
                               ('queued', 'running', 'succeeded', 'failed', 'stopped', 'skipped')}
#: static/js/scan_detail.js asks through T('key'), which is SecOps.t('scan.live.' + key) (SCAN-DETAIL-01).
PREFIXED = {'static/js/scan_detail.js': ('scan.live.', re.compile(r"\bT\(\s*'([a-z_]+)'\s*[,)]"))}


def _used_keys():
    keys = set(DYNAMIC)
    for path in JS_FILES:
        keys |= set(CALL.findall((ROOT / path).read_text(encoding='utf-8')))
    for path, (prefix, pattern) in PREFIXED.items():
        keys |= {prefix + key for key in pattern.findall((ROOT / path).read_text(encoding='utf-8'))}
    return keys


def _base(key):
    return re.sub(r'_(one|other)$', '', key)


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


def _messages(app, path='/findings'):
    from flask import g
    from services.locale_service import js_messages
    with app.test_request_context(path):
        g.pop('_flask_babel', None)
        return js_messages()


def test_every_key_the_scripts_use_exists(app):
    catalog = {_base(k) for k in _messages(app)}
    assert _used_keys() - catalog == set()


def test_no_key_is_unused(app):
    assert {_base(k) for k in _messages(app)} - _used_keys() == set()


def test_plural_keys_come_in_pairs(app):
    keys = set(_messages(app))
    for key in keys:
        if key.endswith('_one'):
            assert key[:-4] + '_other' in keys
        if key.endswith('_other'):
            assert key[:-6] + '_one' in keys


def test_placeholders_are_left_for_the_browser(app):
    messages = _messages(app)
    assert messages['bulk.confirm_apply_other'] == "Apply '%(action)s' to %(n)s findings?"
    assert messages['activity.by'] == 'By: %(name)s'


def test_messages_follow_the_request_language(app):
    from services.branding_service import BrandingService
    app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'tr')
    BrandingService.invalidate_cache()
    try:
        assert _messages(app)['severity.critical'] == 'Kritik'
    finally:
        app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'en')
        BrandingService.invalidate_cache()
    assert _messages(app)['severity.critical'] == 'Critical'


def _page(app, fake_messages=None):
    from models import User, db
    user = User(id='i18n06-js', name='JS Tester', email='js@test.local')
    user.role = 'admin'
    db.session.merge(user)
    db.session.commit()
    client = app.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = 'i18n06-js'
        sess['_fresh'] = True
    if fake_messages is None:
        return client.get('/findings').get_data(as_text=True)
    with patch('services.locale_service.js_messages', return_value=fake_messages):
        return client.get('/findings').get_data(as_text=True)


def _block(html):
    m = re.search(r'<script type="application/json" id="i18nMessages">(.*?)</script>', html, re.S)
    assert m, 'no #i18nMessages block in base.html'
    return m.group(1)


def test_base_renders_the_messages_as_json(app):
    data = json.loads(_block(_page(app)))
    assert data['theme.to_dark'] == 'Switch to dark theme'


def test_a_message_cannot_close_the_script_block(app):
    hostile = '</script><script>alert(1)</script>'
    html = _page(app, {'x.y': hostile})
    block = _block(html)
    assert '</script>' not in block
    assert json.loads(block) == {'x.y': hostile}
