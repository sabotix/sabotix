"""The website link of the header, the footer and the sign-in page, and the unsaved-changes bar of the settings page.

- `services/product_identity.website_url` follows `source_code_url`: the operator's WEBSITE_URL wins over the address
  built into the version; anything that is not an http(s) address with a host gives no link.
- The header (beside the help button), the footer (beside "Source code") and the sign-in page show the instance name as
  the link's text, through `|safe_href`, in a new tab.
- WEBSITE_URL is a registry setting in the section of the source address, now "Links".
- The settings page carries the markup the unsaved-changes guard needs (static/js/secops.js `initUnsavedGuard`); what
  the script does with it needs a browser and is not tested here.
"""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.test_oss_01_source_link import (BRANDING, NOT_AN_ADDRESS, OPERATOR, SAVE, UPSTREAM,
                                           SourceLinkTestCase)

ROOT = Path(__file__).resolve().parent.parent
SITE = 'https://www.example.org/product'
GROUP = 'branding|Links'


class WebsiteUrlTest(unittest.TestCase):
    """The pure function: no Flask, no database."""

    def setUp(self):
        from services import product_identity
        self.identity = product_identity

    def test_the_shipped_default_is_an_address_or_a_placeholder_that_gives_no_link(self):
        shipped = self.identity.PRODUCT_WEBSITE_URL
        expected = shipped if shipped.startswith(('http://', 'https://')) else ''
        self.assertEqual(self.identity.website_url(None), expected)

    def test_the_operators_address_wins_and_a_hostile_one_falls_back(self):
        with mock.patch.object(self.identity, 'PRODUCT_WEBSITE_URL', SITE):
            self.assertEqual(self.identity.website_url(f' {OPERATOR} '), OPERATOR)
            for value in (None, '', 'javascript:alert(1)', '//example.org', 'https://user:pw@example.org/'):
                with self.subTest(repr(value)):
                    self.assertEqual(self.identity.website_url(value), SITE)
        with mock.patch.object(self.identity, 'PRODUCT_WEBSITE_URL', NOT_AN_ADDRESS):
            self.assertEqual(self.identity.website_url('data:text/html,x'), '')
            self.assertEqual(self.identity.website_url(None), '')


class WebsiteLinkPageTest(SourceLinkTestCase):

    def setUp(self):
        os.environ.pop('WEBSITE_URL', None)
        super().setUp()
        patcher = mock.patch.object(self.identity, 'PRODUCT_WEBSITE_URL', NOT_AN_ADDRESS)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        os.environ.pop('WEBSITE_URL', None)
        super().tearDown()

    def built_in(self, value):
        patcher = mock.patch.object(self.identity, 'PRODUCT_WEBSITE_URL', value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def put(self, key, value):
        from services.settings_service import SettingsService
        SettingsService().set(key, value)
        self.db.session.remove()

    def page(self, uid='r2-admin', path=BRANDING):
        self.login(uid)
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def link(self, html, place):
        """The `<a ...>...</a>` of the website link in that place."""
        mark = html.index(f'data-website-link="{place}"')
        return html[html.rindex('<a ', 0, mark):html.index('</a>', mark)]

    def sign_in_page(self):
        from flask import render_template
        self.db.session.remove()
        with self.app.test_request_context('/'):
            return render_template('login.html')

    def test_the_built_in_address_is_linked_in_all_three_places_under_the_instance_name(self):
        self.built_in(SITE)
        self.put('SITE_NAME', 'Acme Watch')
        signed_in = self.page()
        for place, html in (('header', signed_in), ('footer', signed_in), ('sign-in', self.sign_in_page())):
            with self.subTest(place):
                link = self.link(html, place)
                self.assertIn(f'href="{SITE}"', link)
                self.assertIn('target="_blank"', link)
                self.assertIn('rel="noopener noreferrer"', link)
                self.assertIn('Acme Watch', link)
        self.assertIn('aria-label="Acme Watch website (opens in a new tab)"', self.link(signed_in, 'header'))
        # The logo block still links home.
        self.assertIn('<a href="/" class="fw-bold text-decoration-none"', signed_in)

    def test_without_an_address_there_is_no_link_anywhere(self):
        for html in (self.page(), self.sign_in_page()):
            self.assertNotIn('data-website-link', html)
            self.assertNotIn(NOT_AN_ADDRESS, html)
        self.assertNotIn('class="login-footer"', self.sign_in_page())

    def test_the_footer_link_does_not_need_a_source_address(self):
        self.upstream(NOT_AN_ADDRESS)
        self.put('WEBSITE_URL', OPERATOR)
        footer = self.footer('r2-user')
        self.assertIn(f'href="{OPERATOR}"', self.link(footer, 'footer'))
        self.assertNotIn('data-source-footer', footer)
        self.assertNotIn('data-licence', footer)

    def test_both_footer_links_are_shown_together(self):
        self.upstream(UPSTREAM)
        self.put('WEBSITE_URL', OPERATOR)
        footer = self.footer('r2-user')
        self.assertIn(f'href="{UPSTREAM}"', footer)
        self.assertIn(f'href="{OPERATOR}"', footer)

    def test_a_hostile_stored_value_never_reaches_an_href(self):
        self.put('WEBSITE_URL', 'javascript:alert(1)')
        for html in (self.footer('r2-user'), self.sign_in_page()):
            self.assertNotIn('javascript:', html)
            self.assertNotIn('data-website-link', html)

    def test_the_sign_in_page_keeps_the_admins_footer_text(self):
        self.built_in(SITE)
        self.put('FOOTER_TEXT', 'Ask the security team')
        html = self.sign_in_page()
        self.assertIn('Ask the security team', html)
        self.assertIn(f'href="{SITE}"', self.link(html, 'sign-in'))

    def test_a_cache_entry_from_before_the_key_uses_the_built_in_address(self):
        from services.branding_service import BrandingService
        self.built_in(SITE)
        old = {'site_name': 'x', 'header_html': None, 'footer_html': None}
        self.assertEqual(BrandingService._hydrate(old)['website_url'], SITE)

    def test_the_templates_go_through_safe_href(self):
        for name, count in (('base.html', 2), ('login.html', 1)):
            with self.subTest(name):
                text = (ROOT / 'templates' / name).read_text(encoding='utf-8')
                self.assertEqual(text.count('website_url|safe_href'), count)

    # -- the setting -------------------------------------------------------------------------------------------------

    def test_the_registry_entry(self):
        from services import setting_registry as registry
        from services.branding_service import _CTX_KEY
        spec = registry.spec_for('WEBSITE_URL')
        self.assertEqual((spec.type, spec.default, spec.group, spec.edit_role),
                         ('url', '', ('branding', 'Links'), 'admin'))
        self.assertFalse(spec.secret or spec.confirm)
        self.assertEqual(spec.invalidates, (_CTX_KEY,))
        with self.assertRaises(registry.SettingValueError):
            registry.parse(spec, 'ftp://example.org')

    def test_the_section_is_titled_links(self):
        page = self.page()
        self.assertIn('id="registry-branding-links"', page)
        self.assertIn('data-unsaved-title="Links"', page)
        self.assertIn('data-setting="WEBSITE_URL"', page)

    def test_an_admin_saves_the_address_and_the_links_follow(self):
        self.built_in(SITE)
        self.login('r2-admin')
        self.client.post(SAVE, data={'group': GROUP, 'WEBSITE_URL': OPERATOR, 'original__WEBSITE_URL': ''})
        self.assertEqual(self.row('WEBSITE_URL'), OPERATOR)
        footer = self.footer('r2-user')
        self.assertIn(f'href="{OPERATOR}"', footer)
        self.assertNotIn(SITE, footer)

    def test_only_an_admin_saves_it(self):
        for uid in ('r2-sec', 'r2-user'):
            with self.subTest(uid):
                self.login(uid)
                self.client.post(SAVE, data={'group': GROUP, 'WEBSITE_URL': OPERATOR, 'original__WEBSITE_URL': ''})
                self.assertIsNone(self.row('WEBSITE_URL'))

    # -- the unsaved-changes bar -------------------------------------------------------------------------------------

    def test_the_settings_page_carries_what_the_guard_needs(self):
        page = self.page()
        self.assertIn('id="unsavedGuard" class="d-none', page)
        self.assertIn('id="settingsSaveRow"', page)
        self.assertIn('data-msg-above="The changes above are not saved yet."', page)
        self.assertIn('data-msg-sections="Your changes in __SECTIONS__ are not saved yet."', page)
        for hook in ('data-guard-message', 'data-guard-save', 'data-guard-save-all', 'data-guard-continue',
                     'data-guard-cancel'):
            with self.subTest(hook):
                self.assertIn(hook, page)

    def test_every_registry_form_of_the_scans_page_is_tracked_and_confirm_fields_are_marked(self):
        from services import setting_registry as registry
        page = self.page(path='/config/settings/scans')
        # One tracked form for each section, the resources table included.
        self.assertEqual(page.count('data-unsaved-title='), page.count('data-registry-group='))
        confirmed = [s for s in registry.specs_in(registry.SCANS_IMPORT_PAGE) if s.confirm]
        confirmed += [s for s in registry.specs_in(registry.RUNNER_PAGE) if s.confirm]
        if confirmed:
            self.assertIn('data-needs-confirm', page)


if __name__ == '__main__':
    unittest.main()
