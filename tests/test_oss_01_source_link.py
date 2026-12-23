"""OSS-01 R-02: the page footer names the licence and links to the source (AGPL-3.0, section 13).

- `services/product_identity.source_code_url` is the one definition of the address: an operator's value wins over the
  upstream repository built into the version; anything that is not an http(s) address with a host (an empty value, the
  export's unfilled placeholder, `javascript:`) gives no link.
- The footer of every signed-in page, for an ordinary user and an admin: the licence always, the link when there is an
  address, rendered through `|safe_href`.
- `SOURCE_CODE_URL` is one registry setting on the Instance branding page: admin only, an http or https address, its
  save drops the branding cache entry, and the page and the footer follow the save.
- The sign-in page carries none of it.
"""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support

ROOT = Path(__file__).resolve().parent.parent
UPSTREAM = 'https://git.example.org/acme/upstream'
OPERATOR = 'https://git.example.net/ops/our-fork'
SAVE = '/config/settings/registry/save'
RESET = '/config/settings/registry/reset'
BRANDING = '/config/settings/branding'
GROUP = 'branding|Source code'
# Neither an address nor the export's placeholder spelling (a test must read the same in both trees).
NOT_AN_ADDRESS = '<NOT_FILLED_IN>'


class SourceCodeUrlTest(unittest.TestCase):
    """The pure function: no Flask, no database."""

    def setUp(self):
        from services import product_identity
        self.identity = product_identity

    def test_the_shipped_default_is_an_address_or_a_placeholder_that_gives_no_link(self):
        shipped = self.identity.SOURCE_REPOSITORY_URL
        if shipped.startswith(('http://', 'https://')):
            self.assertEqual(self.identity.source_code_url(None), shipped)
        else:
            self.assertEqual(self.identity.source_code_url(None), '')
            self.assertEqual(self.identity.source_code_url(''), '')

    def test_the_licence_is_named(self):
        self.assertEqual(self.identity.LICENCE_NAME, 'AGPL-3.0')

    def test_the_default_is_the_upstream_repository(self):
        with mock.patch.object(self.identity, 'SOURCE_REPOSITORY_URL', UPSTREAM):
            for empty in (None, '', '   '):
                with self.subTest(empty):
                    self.assertEqual(self.identity.source_code_url(empty), UPSTREAM)

    def test_the_operators_address_wins(self):
        with mock.patch.object(self.identity, 'SOURCE_REPOSITORY_URL', UPSTREAM):
            self.assertEqual(self.identity.source_code_url(f' {OPERATOR} '), OPERATOR)

    def test_a_placeholder_is_not_an_address(self):
        with mock.patch.object(self.identity, 'SOURCE_REPOSITORY_URL', NOT_AN_ADDRESS):
            self.assertEqual(self.identity.source_code_url(None), '')
            self.assertEqual(self.identity.source_code_url(NOT_AN_ADDRESS), '')
            # An operator address still works while the default is unfilled.
            self.assertEqual(self.identity.source_code_url(OPERATOR), OPERATOR)

    def test_only_http_and_https_with_a_host_and_no_login_count(self):
        hostile = ('javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'data:text/html,x', 'ftp://example.org/x',
                   'mailto:a@example.org', '//example.org/x', '/relative', 'https://', 'https:///nohost',
                   'https://user:secret@example.org/x', 'https://example.org/a b', 'https://example.org/\nx',
                   'git@example.org:acme/x.git', 'https://example.org/' + 'a' * 2100)
        with mock.patch.object(self.identity, 'SOURCE_REPOSITORY_URL', NOT_AN_ADDRESS):
            for value in hostile:
                with self.subTest(value[:40]):
                    self.assertEqual(self.identity.source_code_url(value), '')
        with mock.patch.object(self.identity, 'SOURCE_REPOSITORY_URL', UPSTREAM):
            for value in hostile:
                with self.subTest('falls back: ' + value[:40]):
                    self.assertEqual(self.identity.source_code_url(value), UPSTREAM)

    def test_a_non_string_is_no_address(self):
        with mock.patch.object(self.identity, 'SOURCE_REPOSITORY_URL', NOT_AN_ADDRESS):
            for value in (None, 0, 1.5, b'https://example.org', ['https://example.org']):
                with self.subTest(repr(value)):
                    self.assertEqual(self.identity.source_code_url(value), '')


class SourceLinkTestCase(unittest.TestCase):
    """An app with an admin, a sec_admin and an ordinary user; the footer rendered for each."""

    def setUp(self):
        pg_support.reset_schema()
        os.environ.pop('SOURCE_CODE_URL', None)
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import NativeAppUser, User, db
        self.db = db
        for uid, role in (('r2-admin', 'admin'), ('r2-sec', 'sec_admin'), ('r2-user', 'user')):
            user = User(id=uid, name=uid, email=f'{uid}@example.test')
            user.role = role
            db.session.add(user)
            db.session.add(NativeAppUser(email=user.email, first_name=uid, last_name='', username=uid))
        db.session.commit()
        self.client = self.app.test_client()
        from services import product_identity
        self.identity = product_identity

    def tearDown(self):
        os.environ.pop('SOURCE_CODE_URL', None)
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers ---------------------------------------------------------------------------------------------------

    def upstream(self, value):
        patcher = mock.patch.object(self.identity, 'SOURCE_REPOSITORY_URL', value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def set_address(self, value):
        from services.settings_service import SettingsService
        SettingsService().set('SOURCE_CODE_URL', value)
        self.db.session.remove()

    def footer(self, uid):
        """The page footer of a signed-in person: base.html rendered with the app's own context processor."""
        from flask import render_template_string
        from flask_login import login_user
        from models import User
        self.db.session.remove()
        with self.app.test_request_context('/'):
            login_user(self.db.session.get(User, uid))
            html = render_template_string("{% extends 'base.html' %}")
        start = html.index('<footer')
        return html[start:html.index('</footer>', start)]

    def login(self, uid):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True

    def row(self, key='SOURCE_CODE_URL'):
        from models import SystemSetting
        self.db.session.expire_all()
        found = self.db.session.get(SystemSetting, key)
        return found.value if found else None

    def save(self, uid, value, original=''):
        self.login(uid)
        return self.client.post(SAVE, data={'group': GROUP, 'SOURCE_CODE_URL': value,
                                            'original__SOURCE_CODE_URL': original})


class FooterTest(SourceLinkTestCase):

    ROLES = ('r2-user', 'r2-admin')

    def test_default_is_the_upstream_repository(self):
        self.upstream(UPSTREAM)
        for uid in self.ROLES:
            with self.subTest(uid):
                footer = self.footer(uid)
                self.assertIn('AGPL-3.0', footer)
                self.assertIn(f'href="{UPSTREAM}"', footer)
                self.assertIn('Source code', footer)
                self.assertIn('data-source-link', footer)

    def test_without_an_address_the_line_is_not_shown(self):
        # An installation with no address for its source (the unfilled placeholder and no setting) says nothing about
        # the licence in the footer: the line appears together with the link, never alone.
        self.upstream(NOT_AN_ADDRESS)
        for uid in self.ROLES:
            with self.subTest(uid):
                footer = self.footer(uid)
                self.assertNotIn('AGPL-3.0', footer)
                self.assertNotIn('data-source-footer', footer)
                self.assertNotIn('Source code', footer)
                self.assertNotIn('data-source-link', footer)
                self.assertNotIn(NOT_AN_ADDRESS, footer)
                self.assertNotIn('href="#"', footer)
                self.assertIn('Copyright', footer)

    def test_the_operators_setting_replaces_the_default(self):
        self.upstream(UPSTREAM)
        self.set_address(OPERATOR)
        for uid in self.ROLES:
            with self.subTest(uid):
                footer = self.footer(uid)
                self.assertIn(f'href="{OPERATOR}"', footer)
                self.assertNotIn(UPSTREAM, footer)

    def test_the_operators_setting_gives_a_link_when_the_default_is_unfilled(self):
        self.upstream(NOT_AN_ADDRESS)
        self.set_address(OPERATOR)
        self.assertIn(f'href="{OPERATOR}"', self.footer('r2-user'))

    def test_a_hostile_stored_value_never_reaches_an_href(self):
        for hostile in ('javascript:alert(1)', 'data:text/html,<b>x</b>', 'ftp://example.org/x'):
            for default in (NOT_AN_ADDRESS, UPSTREAM):
                with self.subTest(hostile[:20] + ' / ' + default[:8]):
                    self.upstream(default)
                    self.set_address(hostile)      # written straight past the page's validation
                    for uid in self.ROLES:
                        footer = self.footer(uid)
                        self.assertNotIn('javascript:', footer)
                        self.assertNotIn('data:text', footer)
                        self.assertNotIn('ftp://', footer)
                        if default == UPSTREAM:
                            self.assertIn(f'href="{UPSTREAM}"', footer)
                        else:
                            self.assertNotIn('data-source-link', footer)

    def test_a_hostile_environment_value_never_reaches_an_href(self):
        self.upstream(NOT_AN_ADDRESS)
        os.environ['SOURCE_CODE_URL'] = 'javascript:alert(1)'
        footer = self.footer('r2-user')
        self.assertNotIn('javascript:', footer)
        self.assertNotIn('data-source-link', footer)

    def test_the_link_is_escaped_in_the_attribute(self):
        self.upstream(NOT_AN_ADDRESS)
        self.set_address('https://example.org/x"onmouseover="alert(1)')
        footer = self.footer('r2-user')
        self.assertNotIn('"onmouseover=', footer)

    def test_the_link_opens_safely(self):
        self.upstream(UPSTREAM)
        footer = self.footer('r2-user')
        self.assertIn('rel="noopener noreferrer"', footer)

    def test_a_real_page_has_it_too(self):
        self.upstream(UPSTREAM)
        self.login('r2-admin')
        response = self.client.get(BRANDING)
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        self.assertIn('data-source-footer', page)
        self.assertIn(f'href="{UPSTREAM}"', page)

    def test_the_sign_in_page_is_untouched(self):
        self.upstream(UPSTREAM)
        from flask import render_template
        with self.app.test_request_context('/'):
            page = render_template('login.html')
        self.assertNotIn('data-source-footer', page)
        self.assertNotIn(UPSTREAM, page)
        text = (ROOT / 'templates' / 'login.html').read_text(encoding='utf-8')
        self.assertNotIn('source_code_url', text)
        self.assertNotIn('licence_name', text)

    def test_the_template_goes_through_safe_href(self):
        text = (ROOT / 'templates' / 'base.html').read_text(encoding='utf-8')
        self.assertIn('source_code_url|safe_href', text)


class SettingTest(SourceLinkTestCase):

    def test_the_registry_entry(self):
        from services import setting_registry as registry
        from services.branding_service import _CTX_KEY
        spec = registry.spec_for('SOURCE_CODE_URL')
        self.assertIsNotNone(spec)
        self.assertEqual((spec.type, spec.default, spec.group), ('url', '', ('branding', 'Source code')))
        self.assertEqual(spec.edit_role, 'admin')
        self.assertFalse(spec.secret or spec.confirm)
        self.assertEqual(spec.invalidates, (_CTX_KEY,))
        self.assertIn('source', str(spec.help).lower())
        self.assertEqual([s.key for s in registry.specs_in(registry.SOURCE_CODE_PAGE)], ['SOURCE_CODE_URL'])

    def test_the_section_is_saved_from_its_page(self):
        from routes.config import _REGISTRY_PAGES, _REGISTRY_PAGE_ARGS
        self.assertEqual(_REGISTRY_PAGES[('branding', 'Source code')], 'config.settings')
        self.assertEqual(_REGISTRY_PAGE_ARGS[('branding', 'Source code')], {'category': 'branding'})

    def test_validation_takes_only_http_and_https(self):
        from services import setting_registry as registry
        spec = registry.spec_for('SOURCE_CODE_URL')
        self.assertEqual(registry.parse(spec, f' {OPERATOR} '), OPERATOR)
        self.assertEqual(registry.parse(spec, 'http://example.org/x'), 'http://example.org/x')
        self.assertEqual(registry.parse(spec, ''), '')
        for bad in ('javascript:alert(1)', 'ftp://example.org', 'example.org/x', 'https://', 'mailto:a@b.test',
                    'https://user:pw@example.org/x', 'https://example.org/a b'):
            with self.subTest(bad), self.assertRaises(registry.SettingValueError):
                registry.parse(spec, bad)

    def test_the_branding_page_shows_the_section_to_an_admin(self):
        self.login('r2-admin')
        page = self.client.get(BRANDING).get_data(as_text=True)
        self.assertIn('data-setting="SOURCE_CODE_URL"', page)
        self.assertIn('data-registry-group="branding|Source code"', page)
        self.assertIn('Source code address', page)

    def test_a_security_admin_cannot_open_the_page_or_save(self):
        self.login('r2-sec')
        self.assertEqual(self.client.get(BRANDING).status_code, 403)
        self.save('r2-sec', OPERATOR)
        self.assertIsNone(self.row())

    def test_an_ordinary_user_cannot_save(self):
        self.save('r2-user', OPERATOR)
        self.assertIsNone(self.row())

    def test_an_admin_saves_an_address_and_the_footer_follows(self):
        self.upstream(NOT_AN_ADDRESS)
        self.assertNotIn('data-source-link', self.footer('r2-user'))
        self.save('r2-admin', OPERATOR)
        self.assertEqual(self.row(), OPERATOR)
        self.assertIn(f'href="{OPERATOR}"', self.footer('r2-user'))
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        rows = self.db.session.query(AuditLog).filter_by(action='settings_update', target_id='SOURCE_CODE_URL').all()
        self.assertEqual(len(rows), 1)

    def test_a_hostile_address_is_refused_with_a_reason(self):
        self.upstream(NOT_AN_ADDRESS)
        self.save('r2-admin', 'javascript:alert(1)')
        self.assertIsNone(self.row())
        page = self.client.get(BRANDING).get_data(as_text=True)
        self.assertIn('data-error="SOURCE_CODE_URL"', page)
        self.assertNotIn('data-source-link', self.footer('r2-user'))

    def test_reset_brings_back_the_built_in_address(self):
        self.upstream(UPSTREAM)
        self.save('r2-admin', OPERATOR)
        self.assertIn(f'href="{OPERATOR}"', self.footer('r2-user'))
        self.login('r2-admin')
        self.client.post(RESET, data={'key': 'SOURCE_CODE_URL'})
        self.assertIsNone(self.row())
        self.assertIn(f'href="{UPSTREAM}"', self.footer('r2-user'))

    def test_a_save_drops_the_cached_branding_context(self):
        from services import setting_registry as registry
        from services.branding_service import BrandingService

        class DictCache:
            def __init__(self):
                self.data = {}

            def get(self, key):
                return self.data.get(key)

            def set(self, key, value, timeout=None):
                self.data[key] = value

            def delete(self, key):
                self.data.pop(key, None)

        cache = DictCache()
        self.app.config['CACHE'] = cache
        self.addCleanup(self.app.config.__setitem__, 'CACHE', None)
        self.upstream(NOT_AN_ADDRESS)
        with self.app.test_request_context('/'):
            self.assertEqual(BrandingService.get_branding_context()['source_url'], '')
        self.assertIn('branding:context', cache.data)
        result = registry.save(registry.SOURCE_CODE_PAGE,
                               {'SOURCE_CODE_URL': OPERATOR, 'original__SOURCE_CODE_URL': ''}, 'admin')
        self.assertEqual(result.saved, ['SOURCE_CODE_URL'])
        self.assertNotIn('branding:context', cache.data)
        self.db.session.remove()
        with self.app.test_request_context('/'):
            self.assertEqual(BrandingService.get_branding_context()['source_url'], OPERATOR)

    def test_a_cache_entry_from_before_the_key_existed_still_reads(self):
        from services.branding_service import BrandingService
        self.upstream(UPSTREAM)
        old = {'site_name': 'Acme', 'header_html': None, 'footer_html': None, 'has_custom_logo': False,
               'has_custom_favicon': False, 'default_locale': 'en'}
        self.assertEqual(BrandingService._hydrate(old)['source_url'], UPSTREAM)


if __name__ == '__main__':
    unittest.main()
