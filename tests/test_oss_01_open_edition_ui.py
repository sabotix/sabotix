"""OSS-01 part 6d: an installation without a licence, without the intel feed and without the included AI service is not
told things that are false (OSS-01 part 6c analysis, items P1 to P4).

The open case is: `SECOPS_LICENCE_REQUIRED` unset, no licence installed, no feed address or key. For each change the
test file checks that case, and the case that must read as before:

- P1 the licence page headline: the "does not require one" sentence in the open case; "needs a licence to run" while the
  deployment requires one; every other state's headline as before.
- P2 the sidebar's Licence item: listed only while a licence is in force (installed, or required), for admin and
  sec_admin; the page itself stays reachable by its address with the same authorisation.
- P3 the AI review tab's included AI service card: not drawn (and no line) while the feed address and key are not both
  set; drawn as before once they are.
- P4 Vuln Intelligence: the feed's "no signing key yet" notice only while the feed is set up or a licence is in force;
  the licence's, which sits in the Licence section, only while a licence is in force (see part 6e below).
- Part 6e, Vuln Intelligence: the Licence section (`id="intel-licence"`, `data-intel-licence`) only while a licence is in
  force or the build trusts at least one licence-signing key (`licence_service.section_shown`).
- ONBOARD-01 S5: the Intel feed card that holds it is drawn only where the feed can matter
  (`intel_feed_card_service.card_shown`, `IntelFeedCardTests`).

The functions that decide are `licence_service.licence_required` / `licence_service.in_force` /
`licence_service.section_shown` and `intel_feed_client.feed_configured`; `test_the_deciding_functions` and
`LicenceSectionTests` pin them.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_keys, licence_keys, licence_service as ls
from tests.prod_05_support import Prod05Case

REQUIRED_SENTENCE = 'This installation needs a licence to run.'
OPEN_SENTENCE = 'No licence is installed, and this installation does not require one.'
LICENCE_PATH = '/licence/'
AI_REVIEW_PAGE = '/config/settings/ai-review'
INTEL_PAGE = '/config/vuln-intel'
FEED_NOTICE = 'This version has no feed signing key yet'
LICENCE_NOTICE = 'This version has no licence signing key yet'
FEED_URL = 'https://feed.example.com/feed/v1/'
FEED_KEY = 'sfk_open-edition-test'


class _OpenEditionCase(Prod05Case):
    """The PROD-05 setup (app, a licence key of the test's own, the flag off, no licence) plus the feed settings."""

    def setUp(self):
        super().setUp()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.addCleanup(self.set_feed, False)
        self.set_feed(False)

    def forget(self):
        from flask import g
        g.pop('_settings_request_memo', None)

    def set_feed(self, on):
        """The feed address and key saved (on) or removed."""
        if on:
            self.settings.set('INTEL_FEED_URL', FEED_URL)
            self.settings.set('INTEL_FEED_LICENCE_KEY', FEED_KEY, is_secret=True)
        else:
            self.settings.delete('INTEL_FEED_URL')
            self.settings.delete('INTEL_FEED_LICENCE_KEY')
        self.forget()

    def no_keys(self):
        """A build that trusts no licence and no feed key (this release), so the gate stays open with the flag set."""
        for target, name in ((licence_keys, 'LICENCE_KEYS'), (intel_feed_keys, 'TRUSTED_KEYS')):
            patcher = mock.patch.object(target, name, ())
            patcher.start()
            self.addCleanup(patcher.stop)

    def html(self, role, path):
        self.forget()
        response = self.client_for(role).get(path)
        self.assertEqual(response.status_code, 200, (role, path))
        return response.get_data(as_text=True)


class DecidingFunctionsTests(_OpenEditionCase):

    def test_the_deciding_functions(self):
        from services import intel_feed_client
        # Open: nothing required, nothing installed, no feed.
        self.assertFalse(ls.licence_required())
        self.assertFalse(ls.in_force(self.db.session))
        self.assertFalse(intel_feed_client.feed_configured(self.settings))
        # The flag puts a licence in force; an installed licence does too; the feed needs address and key.
        self.flag()
        self.assertTrue(ls.in_force(self.db.session))
        os.environ.pop(ls.REQUIRED_ENV)
        self.install()
        self.assertTrue(ls.in_force(self.db.session))
        self.set_feed(True)
        self.assertTrue(intel_feed_client.feed_configured(self.settings))
        self.settings.delete('INTEL_FEED_LICENCE_KEY')
        self.forget()
        self.assertFalse(intel_feed_client.feed_configured(self.settings))

    def test_a_licence_state_that_cannot_be_read_counts_as_in_force(self):
        with mock.patch.object(ls, 'licence_status', side_effect=RuntimeError('boom')):
            self.assertTrue(ls.in_force(self.db.session))

    def test_feed_enabled_still_needs_the_switch_and_both_settings(self):
        from services import intel_feed_client
        self.set_feed(True)
        self.assertFalse(intel_feed_client.feed_enabled(self.settings))      # configured, switch off
        self.settings.set('INTEL_FEED_ENABLED', 'true')
        self.addCleanup(self.settings.delete, 'INTEL_FEED_ENABLED')
        self.forget()
        self.assertTrue(intel_feed_client.feed_enabled(self.settings))
        self.settings.delete('INTEL_FEED_URL')
        self.forget()
        self.assertFalse(intel_feed_client.feed_enabled(self.settings))


class LicencePageHeadlineTests(_OpenEditionCase):
    """P1."""

    def test_the_open_case_says_the_installation_does_not_require_a_licence(self):
        self.no_keys()
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role):
                html = self.html(role, LICENCE_PATH)
                self.assertIn('No licence is installed', html)
                self.assertIn(OPEN_SENTENCE, html)
                self.assertNotIn(REQUIRED_SENTENCE, html)

    def test_a_deployment_that_requires_a_licence_reads_as_before(self):
        self.no_keys()
        self.flag()
        html = self.html('admin', LICENCE_PATH)
        self.assertIn('No licence is installed', html)
        self.assertIn(REQUIRED_SENTENCE, html)
        self.assertNotIn(OPEN_SENTENCE, html)

    def test_the_other_states_read_as_before(self):
        self.put_in_state('expired')
        self.assertIn('The licence has expired', self.html('admin', LICENCE_PATH))
        self.put_in_state('active')
        html = self.html('admin', LICENCE_PATH)
        self.assertIn('Licence valid', html)
        for sentence in (OPEN_SENTENCE, REQUIRED_SENTENCE):
            self.assertNotIn(sentence, html)

    def test_headline_follows_the_states_required_field(self):
        from routes.licence import headline
        with self.app.test_request_context():
            open_state = ls.licence_status(self.db.session)
            self.assertEqual(headline(open_state), ('No licence is installed', OPEN_SENTENCE))
            self.assertEqual(headline(dict(open_state, required=True)), ('No licence is installed', REQUIRED_SENTENCE))


class SidebarLicenceItemTests(_OpenEditionCase):
    """P2."""

    def neutral(self):
        from flask import url_for
        with self.app.test_request_context():
            return url_for('whats_new.page')

    def listed(self, role):
        return f'href="{LICENCE_PATH}"' in self.html(role, self.neutral())

    def test_the_open_case_lists_no_licence_item_and_the_page_stays_reachable(self):
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role):
                self.assertFalse(self.listed(role))
                self.assertEqual(self.client_for(role).get(LICENCE_PATH).status_code, 200)
        # Authorisation unchanged: anyone else is refused while the installation is not locked.
        for role in ('po', 'user'):
            with self.subTest(role=role):
                self.assertEqual(self.client_for(role).get(LICENCE_PATH).status_code, 403)

    def test_an_installed_licence_lists_it_for_admin_and_sec_admin_only(self):
        self.put_in_state('active')
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role):
                self.assertTrue(self.listed(role))
        for role in ('manager', 'po', 'user'):
            with self.subTest(role=role):
                self.assertFalse(self.listed(role))

    def test_a_deployment_that_requires_a_licence_lists_it(self):
        self.no_keys()
        self.flag()
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role):
                self.assertTrue(self.listed(role))

    def test_a_licence_that_cannot_be_read_still_lists_it(self):
        with mock.patch.object(ls, 'licence_status', side_effect=RuntimeError('boom')):
            self.assertTrue(self.listed('admin'))


class IncludedAiServiceCardTests(_OpenEditionCase):
    """P3."""

    LINE = 'becomes available with a licence'

    def assert_nothing_of_the_card(self, html):
        self.assertNotIn(self.LINE, html)
        self.assertNotIn('data-ai-gateway=', html)
        self.assertNotIn('id="ai-gateway-card"', html)

    def test_the_open_case_draws_neither_card_nor_line(self):
        from services import ai_gateway_card
        self.assert_nothing_of_the_card(self.html('admin', AI_REVIEW_PAGE))
        from models import User
        admin = self.db.session.get(User, 'prod05-admin')
        self.assertIsNone(ai_gateway_card.card_view(self.settings, admin))

    def test_an_address_alone_or_a_key_alone_is_not_a_feed(self):
        self.settings.set('INTEL_FEED_URL', FEED_URL)
        self.forget()
        self.assert_nothing_of_the_card(self.html('admin', AI_REVIEW_PAGE))
        self.set_feed(False)
        self.settings.set('INTEL_FEED_LICENCE_KEY', FEED_KEY, is_secret=True)
        self.forget()
        self.assert_nothing_of_the_card(self.html('admin', AI_REVIEW_PAGE))

    def test_a_configured_feed_draws_the_card_as_before(self):
        self.set_feed(True)
        html = self.html('admin', AI_REVIEW_PAGE)
        self.assertIn('id="ai-gateway-card"', html)
        self.assertIn('data-ai-gateway="off"', html)
        self.assertNotIn(self.LINE, html)

    def test_a_configured_feed_with_a_licence_that_leaves_ai_review_out_keeps_the_line(self):
        self.set_feed(True)
        with mock.patch.object(ls, 'allows', side_effect=lambda right, *a, **k: right != ls.RIGHT_AI_REVIEW):
            html = self.html('admin', AI_REVIEW_PAGE)
        self.assertIn('data-ai-gateway="unavailable"', html)
        self.assertIn(self.LINE, html)

    def test_a_deployment_that_requires_a_licence_but_has_no_feed_still_has_no_card(self):
        """The card follows the feed, not the licence flag: without the feed there is no service to describe."""
        self.no_keys()
        self.flag()
        self.assert_nothing_of_the_card(self.html('admin', AI_REVIEW_PAGE))


class VulnIntelKeyNoticesTests(_OpenEditionCase):
    """P4."""

    def setUp(self):
        super().setUp()
        self.no_keys()

    def notices(self):
        html = self.html('admin', INTEL_PAGE)
        return {'feed': 'data-intel-feed-no-key' in html and FEED_NOTICE in html,
                'licence': 'data-intel-licence-no-key' in html and LICENCE_NOTICE in html,
                'any_marker': 'data-intel-feed-no-key' in html or 'data-intel-licence-no-key' in html}

    def test_the_open_case_shows_neither_notice(self):
        self.assertEqual(self.notices(), {'feed': False, 'licence': False, 'any_marker': False})

    def test_a_configured_feed_shows_the_feed_notice_as_before(self):
        """The licence notice lives in the Licence section, which a build with no licence key and no licence in force
        does not draw (`LicenceSectionTests`); with the flag set as well, both are drawn."""
        self.set_feed(True)
        self.assertEqual(self.notices(), {'feed': True, 'licence': False, 'any_marker': True})
        self.flag()
        self.assertEqual(self.notices(), {'feed': True, 'licence': True, 'any_marker': True})

    def test_an_address_alone_shows_neither(self):
        self.settings.set('INTEL_FEED_URL', FEED_URL)
        self.forget()
        self.assertFalse(self.notices()['any_marker'])

    def test_a_deployment_that_requires_a_licence_shows_both_as_before(self):
        self.flag()
        self.assertEqual(self.notices(), {'feed': True, 'licence': True, 'any_marker': True})

    def test_an_installed_licence_shows_the_feed_notice_and_the_licence_notice_follows_the_keys(self):
        with mock.patch.object(licence_keys, 'LICENCE_KEYS', (self.licence_signer.key,)):
            self.install()
        # The build trusts none again: the licence no longer verifies, but one is installed, so it is in force.
        ls.invalidate_cache()
        self.assertEqual(self.notices(), {'feed': True, 'licence': True, 'any_marker': True})
        with mock.patch.object(licence_keys, 'LICENCE_KEYS', (self.licence_signer.key,)):
            self.assertEqual(self.notices(), {'feed': True, 'licence': False, 'any_marker': True})

    def test_a_build_with_both_keys_never_shows_them(self):
        self.set_feed(True)
        with mock.patch.object(intel_feed_keys, 'TRUSTED_KEYS', (self.licence_signer.key,)), \
                mock.patch.object(licence_keys, 'LICENCE_KEYS', (self.licence_signer.key,)):
            self.assertEqual(self.notices(), {'feed': False, 'licence': False, 'any_marker': False})


class IntelFeedCardTests(_OpenEditionCase):
    """ONBOARD-01 S5: the Intel feed card is drawn only where the feed can matter
    (`intel_feed_card_service.card_shown`): configured, a Licence section to hold, or a trusted feed key."""

    MARKS = ('id="intel-feed"', 'id="intel-download"', 'data-intel-feed-upload', 'data-intel-feed-settings',
             'data-setting="INTEL_FEED_LICENCE_KEY"')

    def setUp(self):
        super().setUp()
        self.no_keys()

    def assert_card(self, drawn, role='admin'):
        html = self.html(role, INTEL_PAGE)
        for mark in self.MARKS:
            with self.subTest(role=role, mark=mark):
                self.assertEqual(mark in html, drawn)
        # the rest of the page is there either way
        self.assertIn('data-registry-group="threat-intel|No-Fix"', html)

    def test_the_open_case_draws_no_card(self):
        for role in ('admin', 'sec_admin'):
            self.assert_card(False, role)

    def test_an_address_alone_is_not_a_configured_feed(self):
        self.settings.set('INTEL_FEED_URL', FEED_URL)
        self.forget()
        self.assert_card(False)

    def test_a_configured_feed_draws_it_as_before(self):
        self.set_feed(True)
        for role in ('admin', 'sec_admin'):
            self.assert_card(True, role)

    def test_a_licence_in_force_draws_it(self):
        self.flag()
        self.assert_card(True)

    def test_a_trusted_feed_key_draws_it_so_a_package_can_be_uploaded(self):
        with mock.patch.object(intel_feed_keys, 'TRUSTED_KEYS', (self.licence_signer.key,)):
            self.assert_card(True)


class ConnectedFeaturesIntelFeedRowTests(_OpenEditionCase):
    """The Intel feed row of Connected features links to the card, so it is listed only where the card is drawn."""

    ROW = 'data-outbound="intel_feed"'

    def setUp(self):
        super().setUp()
        self.no_keys()

    def assert_row(self, listed):
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role, listed=listed):
                html = self.html(role, '/config/connected-features')
                self.assertEqual(self.ROW in html, listed)
                self.assertIn('data-outbound="epss"', html)         # the other rows stay
                card = 'id="intel-feed"' in self.html(role, INTEL_PAGE)
                self.assertEqual(card, listed)

    def test_the_open_case_lists_no_row(self):
        self.assert_row(False)

    def test_a_configured_feed_lists_it(self):
        self.set_feed(True)
        self.assert_row(True)

    def test_a_licence_in_force_lists_it(self):
        self.flag()
        self.assert_row(True)

    def test_a_trusted_feed_key_lists_it(self):
        with mock.patch.object(intel_feed_keys, 'TRUSTED_KEYS', (self.licence_signer.key,)):
            self.assert_row(True)


class LicenceSectionTests(_OpenEditionCase):
    """Vuln Intelligence draws the Licence section only where a licence can matter: one in force, or a build that
    trusts a licence-signing key. The route passes one flag (`licence_service.section_shown`); the template reads it."""

    def drawn(self, role='admin'):
        html = self.html(role, INTEL_PAGE)
        found = 'data-intel-licence' in html
        if found:                                               # the section sits inside the Intel feed card
            self.assertIn('id="intel-feed"', html)
            self.assertIn('id="intel-download"', html)
        self.assertEqual(found, 'id="intel-licence"' in html)
        self.assertEqual(found, 'data-licence-upload' in html or 'data-licence-admin-only' in html)
        return found

    def test_the_deciding_function(self):
        self.no_keys()
        self.assertFalse(ls.section_shown(self.db.session))     # no key, nothing in force
        self.flag()
        self.assertTrue(ls.section_shown(self.db.session))      # required
        os.environ.pop(ls.REQUIRED_ENV)
        self.assertFalse(ls.section_shown(self.db.session))
        with mock.patch.object(licence_keys, 'LICENCE_KEYS', (self.licence_signer.key,)):
            self.assertTrue(ls.section_shown(self.db.session))  # a trusted key, nothing in force
        with mock.patch.object(ls, 'licence_status', side_effect=RuntimeError('boom')):
            self.assertTrue(ls.section_shown(self.db.session))  # an unreadable state is shown, not taken away

    def test_the_open_case_draws_no_licence_section_for_anyone(self):
        self.no_keys()
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role):
                self.assertFalse(self.drawn(role))

    def test_a_deployment_that_requires_a_licence_draws_it(self):
        self.no_keys()
        self.flag()
        self.assertTrue(self.drawn('admin'))
        self.assertTrue(self.drawn('sec_admin'))

    def test_a_trusted_licence_key_draws_it(self):
        self.no_keys()
        with mock.patch.object(licence_keys, 'LICENCE_KEYS', (self.licence_signer.key,)):
            self.assertTrue(self.drawn('admin'))
            self.assertIn('data-licence-upload', self.html('admin', INTEL_PAGE))
            self.assertIn('data-licence-admin-only', self.html('sec_admin', INTEL_PAGE))

    def test_an_installed_licence_draws_it_in_every_state_the_links_point_at(self):
        """The status band and the AI Review note link to `#intel-licence` only while a licence is in force."""
        for state in ('active', 'expired', 'not_yet_valid', 'invalid', 'inactive'):
            with self.subTest(state=state):
                self.put_in_state(state)
                with mock.patch.object(licence_keys, 'LICENCE_KEYS', ()):
                    ls.invalidate_cache()
                    self.assertTrue(self.drawn('admin'))

    def test_a_licence_state_that_cannot_be_read_draws_it(self):
        self.no_keys()
        with mock.patch.object(ls, 'licence_status', side_effect=RuntimeError('boom')):
            self.assertTrue(self.drawn('admin'))

    def test_the_upload_route_is_unchanged_where_the_section_is_not_drawn(self):
        """Not drawn is not closed: the refusal of a file a build cannot verify still comes from the route."""
        import io
        self.no_keys()
        self.forget()
        response = self.client_for('admin').post(
            '/config/vuln-intel/licence', data={'licence_file': (io.BytesIO(b'{}'), 'x.secops-licence')},
            content_type='multipart/form-data')
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/config/vuln-intel#intel-licence'))


if __name__ == '__main__':
    unittest.main()
