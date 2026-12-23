"""INT-06 part H: the "Included AI service" card on the AI Review settings tab (`services/ai_gateway_card.py`,
`templates/config/partials/ai_gateway_card.html`).

- Only an administrator gets the card; a security administrator and the read-only manager read the tab as before, the
  other roles do not reach it.
- Without the intel feed address and key (OSS-01) an administrator reads nothing about the included AI service. With
  them set but not usable, or with a licence that leaves AI review out, an administrator reads one information line and
  nothing to press.
- Configured and off (or accepted under an older notice): the versioned data notice, the acknowledgement, the Enable
  form with the app's CSRF field; the rendered form really turns the service on through part G's route.
- On: Disable and Test the connection, the pause, the last known usage, and a notice at 90 % of the limit and at the
  limit.
- The page never carries the licence key, a prefix of it, the installation id or a header name; the card posts only to
  part G's endpoints and the priority endpoint of the G/H review (L2).
- Turkish renders for a user whose locale is Turkish.
"""
import os
import re
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from tests import pg_support
from tests.ai_gateway_fake import KEY

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

FEED_URL = 'https://feed.example.com/feed/v1/'
PAGE = '/config/settings/ai-review'
GATEWAY_KEYS = ('AI_GATEWAY_ENABLED', 'AI_GATEWAY_ACKNOWLEDGED_AT', 'AI_GATEWAY_NOTICE_VERSION', 'AI_GATEWAY_PRIORITY',
                'AI_GATEWAY_INSTALLATION_ID', 'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY',
                'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__AI_GATEWAY')
USERS = (('h06-admin', 'admin'), ('h06-secadmin', 'sec_admin'), ('h06-manager', 'manager'), ('h06-po', 'po'),
         ('h06-user', 'user'))
#: What only the card (or its information line) puts on the page.
CARD_MARKERS = ('id="ai-gateway-card"', 'data-ai-gateway=', '/config/ai-gateway/', 'name="acknowledge"')


def region(html):
    """The card: from its first tag to the settings form that follows it."""
    start = html.index('id="ai-gateway-card"')
    return html[start:html.index('id="settingsForm"', start)]


class _Case(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls._env = patch.dict(os.environ, {})
        cls._env.start()
        for key in GATEWAY_KEYS + ('SECOPS_LICENCE_REQUIRED',):
            os.environ.pop(key, None)
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            run_migrations(cls.app)

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()
        cls._env.stop()

    def setUp(self):
        from flask_babel import refresh
        from models import User, db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self._clean()
        for user_id, role in USERS:
            user = db.session.get(User, user_id)
            if user is None:
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.example')
                user.role = role
                db.session.add(user)
            user.locale = None
        db.session.commit()
        refresh()

    def tearDown(self):
        from flask_babel import refresh
        self.db.session.rollback()
        self._clean()
        refresh()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import AuditLog, SystemSetting
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(GATEWAY_KEYS)).delete(
            synchronize_session=False)
        self.db.session.query(AuditLog).filter(AuditLog.action.like('ai_gateway_%')).delete(synchronize_session=False)
        self.db.session.commit()
        from services import ai_gateway_service
        ai_gateway_service.reset_state()
        self.forget()

    def forget(self):
        """The settings service memoises reads on `g` for the request, and the test's app context is shared with the
        client's requests; a test that writes between reads drops it."""
        from flask import g
        g.pop('_settings_request_memo', None)

    def configure_feed(self, url=FEED_URL, key=KEY):
        self.settings.set('INTEL_FEED_URL', url)
        self.settings.set('INTEL_FEED_LICENCE_KEY', key, is_secret=True)
        self.forget()

    def user(self, user_id='h06-admin'):
        from models import User
        return self.db.session.get(User, user_id)

    def turn_on(self):
        from services import ai_gateway_service as service
        self.configure_feed()
        service.enable(self.user(), self.settings, notice_version=service.NOTICE_VERSION)
        self.forget()

    def remember(self, used, limit, period='month', days=20):
        from services import ai_gateway_service as service
        from services.ai_gateway_client import GatewayUsage
        service.remember_usage(GatewayUsage(used=used, limit=limit, period=period,
                                            resets_at=datetime.now(timezone.utc) + timedelta(days=days)))

    def client_as(self, user_id):
        from flask import g
        g.pop('_login_user', None)
        self.forget()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True
        return client

    def page(self, user_id='h06-admin', locale=None):
        from flask_babel import refresh
        if locale:
            user = self.user(user_id)
            user.locale = locale
            self.db.session.commit()
        refresh()
        response = self.client_as(user_id).get(PAGE)
        self.assertEqual(response.status_code, 200, user_id)
        return response.get_data(as_text=True)


class WhoSeesTheCardTests(_Case):

    def test_only_an_admin_gets_the_card_in_every_state(self):
        # (prepare, whether the card is drawn for an admin): OSS-01 part 6d, without the feed address and key there is
        # no included AI service to describe, so the first state draws nothing for anyone.
        for prepare, drawn in ((lambda: None, False), (self.configure_feed, True), (self.turn_on, True)):
            prepare()
            for user_id in ('h06-secadmin', 'h06-manager'):
                html = self.page(user_id)
                for marker in CARD_MARKERS:
                    self.assertNotIn(marker, html, (user_id, marker))
                self.assertNotIn('becomes available with a licence', html)
            admin = self.page('h06-admin')
            if drawn:
                self.assertIn('data-ai-gateway=', admin)
            else:
                for marker in CARD_MARKERS:
                    self.assertNotIn(marker, admin, marker)

    def test_the_roles_that_do_not_read_the_tab_do_not_get_it(self):
        self.turn_on()
        for user_id in ('h06-po', 'h06-user'):
            response = self.client_as(user_id).get(PAGE)
            self.assertEqual(response.status_code, 302, user_id)
            body = response.get_data(as_text=True)
            for marker in CARD_MARKERS:
                self.assertNotIn(marker, body)

    def test_the_view_is_none_for_anyone_but_an_admin(self):
        from flask_login import AnonymousUserMixin

        from services import ai_gateway_card
        self.turn_on()
        self.assertIsNone(ai_gateway_card.card_view(self.settings, None))
        self.assertIsNone(ai_gateway_card.card_view(self.settings, AnonymousUserMixin()))
        for user_id in ('h06-secadmin', 'h06-manager', 'h06-po', 'h06-user'):
            self.assertIsNone(ai_gateway_card.card_view(self.settings, self.user(user_id)), user_id)
        self.assertEqual(ai_gateway_card.card_view(self.settings, self.user('h06-admin'))['state'], 'on')

    def test_the_gateway_endpoints_are_these_four(self):
        rules = sorted(rule.rule for rule in self.app.url_map.iter_rules() if 'ai-gateway' in rule.rule)
        self.assertEqual(rules, ['/config/ai-gateway/disable', '/config/ai-gateway/enable', '/config/ai-gateway/priority',
                                 '/config/ai-gateway/test'])


class UnavailableTests(_Case):

    def assert_only_the_line(self, html):
        self.assertIn('data-ai-gateway="unavailable"', html)
        self.assertIn('The included AI service becomes available with a licence.', html)
        for needle in ('id="ai-gateway-card"', '/config/ai-gateway/', 'name="acknowledge"', 'Turn on the included AI service',
                       'Test the connection'):
            self.assertNotIn(needle, html, needle)

    def assert_no_card_and_no_line(self, html):
        """OSS-01: an installation without the intel feed set up is told nothing about the included AI service."""
        for marker in CARD_MARKERS:
            self.assertNotIn(marker, html, marker)
        self.assertNotIn('becomes available with a licence', html)

    def test_nothing_is_configured(self):
        self.assert_no_card_and_no_line(self.page('h06-admin'))

    def test_an_address_without_a_key_or_a_key_without_an_address(self):
        self.settings.set('INTEL_FEED_URL', FEED_URL)
        self.forget()
        self.assert_no_card_and_no_line(self.page('h06-admin'))
        self._clean()
        self.settings.set('INTEL_FEED_LICENCE_KEY', KEY, is_secret=True)
        self.forget()
        self.assert_no_card_and_no_line(self.page('h06-admin'))

    def test_an_address_the_client_does_not_take(self):
        self.configure_feed(url='http://feed.example.com/feed/v1/')
        self.assert_only_the_line(self.page('h06-admin'))

    def test_a_licence_that_leaves_ai_review_out(self):
        from services import licence_service
        self.configure_feed()
        with patch.object(licence_service, 'allows', side_effect=lambda right, *a, **k: right != licence_service.RIGHT_AI_REVIEW):
            self.assert_only_the_line(self.page('h06-admin'))
        self.assertIn('id="ai-gateway-card"', self.page('h06-admin'))

    def test_a_licence_that_cannot_be_read_reads_as_unavailable(self):
        from services import licence_service
        self.configure_feed()
        with patch.object(licence_service, 'allows', side_effect=RuntimeError('boom')):
            self.assert_only_the_line(self.page('h06-admin'))

    def test_the_page_of_the_other_roles_is_the_page_of_today(self):
        """A security administrator's page carries nothing of the card, configured or not; an administrator whose feed
        is configured reads no information line either."""
        plain = self.page('h06-secadmin')
        self.configure_feed()
        configured = self.page('h06-secadmin')
        for html in (plain, configured):
            for marker in CARD_MARKERS:
                self.assertNotIn(marker, html)
        admin = self.page('h06-admin')
        self.assertNotIn('becomes available with a licence', admin)


class OffTests(_Case):

    def setUp(self):
        super().setUp()
        self.configure_feed()

    def test_the_notice_the_acknowledgement_and_the_enable_form(self):
        from services import ai_gateway_service as service
        html = self.page('h06-admin')
        card = region(html)
        self.assertIn('data-ai-gateway="off"', card)
        self.assertIn('Before you turn on the included AI service', card)
        for needle in ('code excerpt', 'sub-processors', 'stores no prompt', 'parser builder'):
            self.assertIn(needle, card)
        self.assertIn(f'data-gw-notice="{service.NOTICE_VERSION}"', card)
        self.assertIn(f'name="notice_version" value="{service.NOTICE_VERSION}"', card)
        self.assertRegex(card, r'<input class="form-check-input" type="checkbox" name="acknowledge" id="gw-acknowledge" value="1" required>')
        self.assertIn('I have read this notice', card)
        self.assertIn('action="/config/ai-gateway/enable"', card)
        self.assertRegex(card, r'name="csrf_token" value="[^"]+"')
        self.assertIn('Gateway: feed.example.com', card)
        for needle in ('/config/ai-gateway/disable', '/config/ai-gateway/test', 'data-gw-usage'):
            self.assertNotIn(needle, card)

    def test_the_rendered_form_turns_the_service_on(self):
        """Post exactly the fields the page renders: they are the fields part G's route reads."""
        from services import ai_gateway_service as service
        card = region(self.page('h06-admin'))
        form = card[card.index('id="gw-enable-form"'):]
        form = form[:form.index('</form>')]
        fields = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', form))
        self.assertEqual(set(fields), {'csrf_token', 'notice_version'})
        fields['acknowledge'] = '1'
        response = self.client_as('h06-admin').post('/config/ai-gateway/enable', data=fields)
        self.assertEqual(response.status_code, 302)
        self.forget()
        self.assertTrue(service.configured(self.settings))
        self.assertIn('data-ai-gateway="on"', self.page('h06-admin'))

    def test_a_raised_notice_version_asks_for_a_new_acceptance(self):
        from services import ai_gateway_service as service
        service.enable(self.user(), self.settings, notice_version=service.NOTICE_VERSION)
        self.forget()
        self.assertIn('data-ai-gateway="on"', self.page('h06-admin'))
        with patch.object(service, 'NOTICE_VERSION', service.NOTICE_VERSION + 1):
            card = region(self.page('h06-admin'))
            self.assertIn('data-ai-gateway="needs_acceptance"', card)
            self.assertIn('data-gw-reaccept', card)
            self.assertIn('The data notice has changed since it was accepted', card)
            self.assertIn(f'name="notice_version" value="{service.NOTICE_VERSION}"', card)
            self.assertIn('name="acknowledge"', card)
            self.assertNotIn('/config/ai-gateway/test', card)


class OnTests(_Case):

    def setUp(self):
        super().setUp()
        self.turn_on()

    def test_disable_and_test_with_the_csrf_field_and_no_enable_form(self):
        card = region(self.page('h06-admin'))
        self.assertIn('data-ai-gateway="on"', card)
        self.assertIn('action="/config/ai-gateway/test"', card)
        self.assertIn('action="/config/ai-gateway/disable"', card)
        self.assertIn('action="/config/ai-gateway/priority"', card)
        # Test, Disable and the priority form (G/H review L2).
        self.assertEqual(len(re.findall(r'name="csrf_token" value="[^"]+"', card)), 3)
        self.assertIn('Test the connection', card)
        self.assertIn('Turn off the included AI service', card)
        for needle in ('/config/ai-gateway/enable', 'name="acknowledge"', 'data-gw-notice'):
            self.assertNotIn(needle, card)

    def test_the_disable_form_turns_it_off(self):
        from services import ai_gateway_service as service
        card = region(self.page('h06-admin'))
        form = card[card.index('action="/config/ai-gateway/disable"'):]
        token = re.search(r'name="csrf_token" value="([^"]+)"', form).group(1)
        response = self.client_as('h06-admin').post('/config/ai-gateway/disable', data={'csrf_token': token})
        self.assertEqual(response.status_code, 302)
        self.forget()
        self.assertFalse(service.switched_on(self.settings))
        self.assertIn('data-ai-gateway="off"', self.page('h06-admin'))

    def test_no_figures_say_so(self):
        card = region(self.page('h06-admin'))
        self.assertIn('No usage figures are known right now', card)
        self.assertRegex(card, r'data-gw-usage hidden')
        self.assertNotIn('data-status-band="ai_gateway', self.page('h06-admin'))

    def test_the_last_known_usage(self):
        self.remember(40, 100)
        card = region(self.page('h06-admin'))
        self.assertRegex(card, r'data-gw-used>40<')
        self.assertRegex(card, r'data-gw-limit>100<')
        self.assertRegex(card, r'data-gw-period>This month<')
        self.assertRegex(card, r'data-gw-resets>[^<—][^<]*<')
        self.assertNotRegex(card, r'data-gw-usage hidden')
        self.assertRegex(card, r'data-gw-no-usage hidden')
        self.assertIn('data-gw-band="none"', card)
        self.assertNotIn('data-status-band="ai_gateway', self.page('h06-admin'))

    def test_a_licence_period_and_no_limit(self):
        self.remember(12, None, period='licence')
        card = region(self.page('h06-admin'))
        self.assertRegex(card, r'data-gw-period>Over the whole licence<')
        self.assertRegex(card, r'data-gw-limit>—<')
        self.assertNotIn('data-status-band="ai_gateway', self.page('h06-admin'))

    def test_the_band_at_ninety_percent(self):
        self.remember(90, 100)
        html = self.page('h06-admin')
        self.assertIn('data-status-band="ai_gateway_limit_near"', html)
        self.assertIn('The included AI service has used 90 of 100 reviews', html)
        self.assertNotIn('ai_gateway_limit_reached', html)
        self.assertIn('data-gw-band="near"', region(html))

    def test_just_under_ninety_percent_has_no_band(self):
        self.remember(89, 100)
        self.assertNotIn('data-status-band="ai_gateway', self.page('h06-admin'))

    def test_the_band_at_the_limit(self):
        self.remember(100, 100)
        html = self.page('h06-admin')
        self.assertIn('data-status-band="ai_gateway_limit_reached"', html)
        self.assertIn('The included AI service has reached its review limit: 100 of 100 used.', html)
        self.assertIn('wait until the count starts again', html)
        self.assertNotIn('ai_gateway_limit_near', html)
        self.assertIn('status-band-warning', html[html.index('ai_gateway_limit_reached') - 120:html.index('ai_gateway_limit_reached')])
        self.assertIn('data-gw-band="reached"', region(html))

    def test_the_band_at_a_licence_limit_says_a_higher_licence(self):
        self.remember(5, 5, period='licence')
        self.assertIn('wait until a licence with a higher limit is installed', self.page('h06-admin'))

    def test_the_bands_are_the_admins(self):
        self.remember(100, 100)
        for user_id in ('h06-secadmin', 'h06-manager'):
            self.assertNotIn('ai_gateway_limit', self.page(user_id), user_id)

    def test_a_pause_is_said(self):
        from services import ai_review_service
        ai_review_service._set_quota_cooldown(ai_review_service.GATEWAY_COOLDOWN_PROVIDER, 'limit_reached',
                                              until=datetime.now(timezone.utc) + timedelta(days=3))
        self.forget()
        card = region(self.page('h06-admin'))
        self.assertIn('data-gw-paused', card)
        self.assertIn('The included AI service is paused until', card)

    def test_the_band_arithmetic(self):
        from services.ai_gateway_card import band_for
        for used, limit, band in ((0, 100, 'none'), (89, 100, 'none'), (90, 100, 'near'), (99, 100, 'near'),
                                  (100, 100, 'reached'), (101, 100, 'reached'), (9, 10, 'near'), (8, 10, 'none'),
                                  (5, None, 'none'), (None, 100, 'none'), (3, 0, 'none')):
            self.assertEqual(band_for(used, limit), band, (used, limit))


class NothingSecretTests(_Case):

    def test_no_key_prefix_installation_id_or_header_is_on_the_page(self):
        from services import ai_gateway_service as service
        self.turn_on()
        installation = service.installation_id()
        self.remember(95, 100)
        for user_id in ('h06-admin', 'h06-secadmin'):
            html = self.page(user_id)
            self.assertNotIn(KEY, html, user_id)
            self.assertNotIn(KEY[:8], html, user_id)
            self.assertNotIn(KEY[:12], html, user_id)
            self.assertNotIn(installation, html, user_id)
        card = region(self.page('h06-admin'))
        for needle in ('Authorization', 'Bearer', 'Idempotency', 'X-Secops', 'X-Request-Id', FEED_URL, '/feed/v1'):
            self.assertNotIn(needle, card, needle)
        self.assertIn('feed.example.com', card)

    def test_the_off_card_does_not_carry_them_either(self):
        from services import ai_gateway_service as service
        self.configure_feed()
        installation = service.installation_id()
        html = self.page('h06-admin')
        self.assertNotIn(KEY, html)
        self.assertNotIn(KEY[:8], html)
        self.assertNotIn(installation, html)

    def test_the_view_holds_only_the_host(self):
        from services import ai_gateway_card
        self.turn_on()
        self.remember(1, 2)
        view = ai_gateway_card.card_view(self.settings, self.user('h06-admin'))
        self.assertEqual(view['host'], 'feed.example.com')
        self.assertNotIn(KEY, repr(view))
        self.assertNotIn(FEED_URL, repr(view))


class TurkishTests(_Case):

    def test_the_off_card_in_turkish(self):
        self.configure_feed()
        card = region(self.page('h06-admin', locale='tr'))
        for needle in ('Dahil AI hizmeti', 'Dahil AI hizmetini açmadan önce', 'Kimin eline geçer', 'Dahil AI hizmetini aç',
                       'Ağ geçidi: feed.example.com', 'Bu bildirimi okudum'):
            self.assertIn(needle, card, needle)
        self.assertNotIn('Turn on the included AI service', card)
        self.assertNotIn('I have read this notice', card)

    def test_the_on_card_and_its_band_in_turkish(self):
        self.turn_on()
        self.remember(92, 100)
        html = self.page('h06-admin', locale='tr')
        card = region(html)
        for needle in ('Bağlantıyı test et', 'Dahil AI hizmetini kapat', 'Bilinen son kullanım', 'Kullanılan inceleme',
                       'Bu ay', 'Test ediliyor...'):
            self.assertIn(needle, card, needle)
        self.assertIn('Dahil AI hizmeti 100 incelemenin 92 tanesini kullandı.', html)
        self.assertNotIn('Test the connection', card)

    def test_the_information_line_in_turkish(self):
        # OSS-01 part 6d: the line is drawn only once the feed address and key are set (here, in a form the client
        # does not take, so the service is unavailable).
        self.configure_feed(url='http://feed.example.com/feed/v1/')
        html = self.page('h06-admin', locale='tr')
        self.assertIn('Dahil AI hizmeti, bir lisansla kullanılabilir hale gelir.', html)

    def test_english_again_after_the_turkish_page(self):
        self.configure_feed()
        self.page('h06-admin', locale='tr')
        user = self.user('h06-admin')
        user.locale = 'en'
        self.db.session.commit()
        self.assertIn('Turn on the included AI service', region(self.page('h06-admin')))


if __name__ == '__main__':
    unittest.main()
