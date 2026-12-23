"""INTG-09 follow-up: GitLab's signing token (plan §3.6; part F's finding).

GitLab generates the signing token itself (`whsec_` + base64, shown once); the HMAC key is the base64 decoding of the
part after `whsec_` (Standard Webhooks). The administrator pastes that token into the connection's Webhooks card; it
is stored write-only under `INTEGRATION_CONNECTION_<id>_WEBHOOK_SIGNING_TOKEN`.

- The verifier against the Standard Webhooks reference library's published vector (the secret, id, timestamp, payload
  and signature of `test_sign_function`), several signatures in one header, a forged signature, a tampered body, a
  timestamp outside our 300 s window, and a malformed timestamp.
- A signed delivery without a stored signing token is refused with its own reason (`no_signing_token`) and the
  secret token in `X-Gitlab-Token` is not used for it (D10: a signed delivery is judged by its signature).
- The secret-token path (`X-Gitlab-Token` = our secret) works as before, with or without a signing token stored.
- The card's field: strict `whsec_<base64>` validation, stored write-only, never shown again, never logged, audit
  detail `***`; clearing it; deleting the connection drops it; admin only; GitLab only.
- The card's GitLab steps say Secret token, and how to use a signing token instead; Polling and Webhooks carry the
  guide's line.
"""
import base64
import logging
import unittest

from tests.intg09_webhook_support import (GITLAB_SIGNING_TOKEN, OTHER_SIGNING_TOKEN, WebhookCase, gitlab_issue_body,
                                          gitlab_token_headers, sign_gitlab)

# Standard Webhooks' reference library, libraries/python/tests/test_webhooks.py, test_sign_function (read on
# 2026-10-05): https://github.com/standard-webhooks/standard-webhooks/blob/main/libraries/python/tests/test_webhooks.py
SPEC_TOKEN = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw'
SPEC_ID = 'msg_p5jXN8AQM9LWM0D4loKWxJek'
SPEC_TIMESTAMP = 1614265330
SPEC_BODY = b'{"test": 2432232314}'
SPEC_SIGNATURE = 'v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE='

SIGNING_KEY = 'INTEGRATION_CONNECTION_{}_WEBHOOK_SIGNING_TOKEN'


def _spec_headers(signature=SPEC_SIGNATURE, *, timestamp=SPEC_TIMESTAMP, webhook_id=SPEC_ID):
    return {'webhook-id': webhook_id, 'webhook-timestamp': str(timestamp), 'webhook-signature': signature}


class SigningVerifierTest(unittest.TestCase):
    """`verify.verify('gitlab', ...)` with a stored signing token; no application needed."""

    SECRET = 'whsec_our-own-generated-secret-for-the-secret-token'

    def check(self, headers, body=SPEC_BODY, *, now=SPEC_TIMESTAMP, signing_token=SPEC_TOKEN):
        from services.integrations.webhooks import verify
        return verify.verify('gitlab', self.SECRET, headers, body, now=now, signing_token=signing_token)

    def test_the_published_example_passes(self):
        self.assertTrue(self.check(_spec_headers()))

    def test_any_of_several_signatures_may_match(self):
        forged = 'v1,' + base64.b64encode(b'x' * 32).decode('ascii')
        header = f'{forged} v1a,hnO3f9T8Ytu9HwrXslvumlUpqtNVqkhqw/enGzPCXe5BdqzCInXqYXFymVJaA7AZdpXwVLPo3mNl8EM+m7TBAg== ' \
                 f'v1,not-base64! {SPEC_SIGNATURE}'
        self.assertTrue(self.check(_spec_headers(header)))
        self.assertEqual(self.check(_spec_headers(f'{forged} v2,{SPEC_SIGNATURE[3:]}')).reason, 'bad_signature',
                         'only v1 entries are compared')

    def test_a_forged_signature_is_refused(self):
        forged = 'v1,' + base64.b64encode(b'\0' * 32).decode('ascii')
        self.assertEqual(self.check(_spec_headers(forged)).reason, 'bad_signature')
        self.assertEqual(self.check(_spec_headers(), signing_token=OTHER_SIGNING_TOKEN).reason, 'bad_signature',
                         'another token signs differently')

    def test_a_tampered_body_id_or_timestamp_is_refused(self):
        self.assertEqual(self.check(_spec_headers(), b'{"test": 2432232315}').reason, 'bad_signature')
        self.assertEqual(self.check(_spec_headers(webhook_id='msg_other')).reason, 'bad_signature')
        self.assertEqual(self.check(_spec_headers(timestamp=SPEC_TIMESTAMP + 1)).reason, 'bad_signature')

    def test_our_window_is_300_seconds_either_way(self):
        from services.integrations.webhooks.verify import GITLAB_TIMESTAMP_WINDOW
        self.assertEqual(GITLAB_TIMESTAMP_WINDOW, 300)
        self.assertTrue(self.check(_spec_headers(), now=SPEC_TIMESTAMP + 300))
        self.assertEqual(self.check(_spec_headers(), now=SPEC_TIMESTAMP + 301).reason, 'stale_timestamp')
        self.assertEqual(self.check(_spec_headers(), now=SPEC_TIMESTAMP - 301).reason, 'stale_timestamp')

    def test_a_malformed_timestamp_is_refused_not_raised(self):
        for value in ('inf', 'nan', '1e3', '-5', '', '1614265330.5', '١٦١٤٢٦٥٣٣٠'):
            with self.subTest(value):
                self.assertFalse(self.check(_spec_headers(timestamp=value)))

    def test_a_signed_delivery_without_a_stored_token_is_refused_with_its_own_reason(self):
        headers = {**_spec_headers(), 'X-Gitlab-Token': self.SECRET}
        verdict = self.check(headers, signing_token=None)
        self.assertEqual((verdict.ok, verdict.reason), (False, 'no_signing_token'),
                         'D10: no fallback to X-Gitlab-Token when a signature is present')

    def test_the_secret_token_path_is_unchanged(self):
        from services.integrations.webhooks import verify
        for token in (None, SPEC_TOKEN):
            with self.subTest(signing_token=bool(token)):
                ok = verify.verify('gitlab', self.SECRET, {'X-Gitlab-Token': self.SECRET}, SPEC_BODY,
                                   signing_token=token)
                self.assertTrue(ok)
                wrong = verify.verify('gitlab', self.SECRET, {'X-Gitlab-Token': 'whsec_wrong'}, SPEC_BODY,
                                      signing_token=token)
                self.assertEqual(wrong.reason, 'bad_signature')

    def test_the_stored_secret_is_never_the_hmac_key(self):
        """The old bug: our secret's UTF-8 bytes keyed the signature. Such a signature no longer passes."""
        import hashlib
        import hmac
        signed = f'{SPEC_ID}.{SPEC_TIMESTAMP}.'.encode() + SPEC_BODY
        old_style = 'v1,' + base64.b64encode(hmac.new(self.SECRET.encode(), signed, hashlib.sha256).digest()).decode()
        self.assertEqual(self.check(_spec_headers(old_style)).reason, 'bad_signature')
        self.assertEqual(self.check(_spec_headers(old_style), signing_token=None).reason, 'no_signing_token')


class SigningTokenShapeTest(unittest.TestCase):

    def test_strict_shape(self):
        from services.integrations.webhooks.verify import signing_key
        self.assertEqual(signing_key(SPEC_TOKEN), base64.b64decode('MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw'))
        self.assertEqual(len(signing_key(GITLAB_SIGNING_TOKEN)), 32)
        bad = {
            'no prefix': 'MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw',
            'other prefix': 'whsk_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw',
            'url-safe alphabet': 'whsec_' + base64.urlsafe_b64encode(b'\xfb\xff' * 16).decode(),
            'bad padding': 'whsec_' + base64.b64encode(b'k' * 32).decode().rstrip('='),
            'inner space': 'whsec_MfKQ9r8GKYqr TwjUPD8ILPZIo2LaLaSw',
            'too short (23 bytes)': 'whsec_' + base64.b64encode(b'k' * 23).decode(),
            'too long (65 bytes)': 'whsec_' + base64.b64encode(b'k' * 65).decode(),
            'empty': 'whsec_',
            'not text': None,
            'our generated secret': 'whsec_' + 'A' * 42 + '-',
        }
        for label, value in bad.items():
            with self.subTest(label):
                self.assertIsNone(signing_key(value))
        self.assertIsNotNone(signing_key('whsec_' + base64.b64encode(b'k' * 64).decode()), '64 bytes is the top')


class _Armed(WebhookCase):

    def setUp(self):
        super().setUp()
        self.set_inbound(True)
        self.connection = self.gitlab_connection()
        self.secret, self.path = self.arm(self.connection)
        self.client = self.admin_client()

    def save_token(self, value, **extra):
        return self.client.post(f'/config/integrations/{self.connection.id}/webhook/signing-token',
                                data={'signing_token': value, **extra})

    def stored(self):
        from models import SystemSetting
        self.db.session.expire_all()
        return self.db.session.get(SystemSetting, SIGNING_KEY.format(self.connection.id))

    def card(self):
        html = self.client.get(f'/config/integrations/{self.connection.id}/edit').get_data(as_text=True)
        start = html.index('id="webhooks"')
        return html[start:html.index('data-github-app-setup', start)], html


class SigningDeliveryTest(_Armed):

    def test_a_signed_delivery_passes_once_the_token_is_pasted(self):
        body = gitlab_issue_body()
        refused = self.post(self.path, body, sign_gitlab(body, GITLAB_SIGNING_TOKEN, webhook_id='s-1'))
        self.assertEqual((refused.status_code, refused.get_json()), (401, {'status': 'rejected'}))
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.webhook_rejected_reason, row.webhook_day_rejected), ('no_signing_token', 1))
        self.assertEqual(self.hooks(), [])

        self.assertEqual(self.save_token(GITLAB_SIGNING_TOKEN).status_code, 302)
        accepted = self.post(self.path, body, sign_gitlab(body, GITLAB_SIGNING_TOKEN, webhook_id='s-2'))
        self.assertEqual((accepted.status_code, accepted.get_json()), (202, {'status': 'queued'}))
        self.assertEqual(self.post(self.path, body, sign_gitlab(body, OTHER_SIGNING_TOKEN, webhook_id='s-3'))
                         .status_code, 401)
        tampered = body.replace(b'"iid": 142', b'"iid": 143')
        self.assertEqual(self.post(self.path, tampered, sign_gitlab(body, GITLAB_SIGNING_TOKEN, webhook_id='s-4'))
                         .status_code, 401)

    def test_a_signed_delivery_without_a_token_is_not_saved_by_the_secret_token(self):
        body = gitlab_issue_body()
        headers = sign_gitlab(body, GITLAB_SIGNING_TOKEN, webhook_id='s-5')
        headers['X-Gitlab-Token'] = self.secret
        self.assertEqual(self.post(self.path, body, headers).status_code, 401)
        self.assertEqual(self.connection_row(self.connection.id).webhook_rejected_reason, 'no_signing_token')
        card, _html = self.card()
        self.assertIn('Signed by GitLab, but no signing token is stored here', card)

    def test_the_secret_token_path_works_with_and_without_a_signing_token(self):
        body = gitlab_issue_body()
        self.assertEqual(self.post(self.path, body, gitlab_token_headers(self.secret, idempotency_key='t-1'))
                         .status_code, 202)
        self.save_token(GITLAB_SIGNING_TOKEN)
        self.assertEqual(self.post(self.path, body, gitlab_token_headers(self.secret, idempotency_key='t-2'))
                         .status_code, 202)
        self.assertEqual(self.post(self.path, body, gitlab_token_headers('whsec_wrong', idempotency_key='t-3'))
                         .status_code, 401)


class SigningTokenFieldTest(_Armed):

    def test_saved_write_only_never_shown_never_logged_audit_stars(self):
        from models import AuditLog
        with self.assertLogs(level=logging.DEBUG) as logs:
            logging.getLogger('intg09.signing.test').debug('capture starts')
            response = self.save_token(f'  {GITLAB_SIGNING_TOKEN}\n')
            page = self.client.get(f'/config/integrations/{self.connection.id}/edit').get_data(as_text=True)
            body = gitlab_issue_body()
            self.post(self.path, body, sign_gitlab(body, GITLAB_SIGNING_TOKEN, webhook_id='w-1'))
            self.post(self.path, body, sign_gitlab(body, OTHER_SIGNING_TOKEN, webhook_id='w-2'))
        self.assertEqual(response.status_code, 302)
        row = self.stored()
        self.assertEqual((row.value, row.is_secret), (GITLAB_SIGNING_TOKEN, True), 'stored trimmed, as a secret')
        self.assertNotIn(GITLAB_SIGNING_TOKEN, page)
        self.assertNotIn(GITLAB_SIGNING_TOKEN[len('whsec_'):], page)
        text = '\n'.join(logs.output)
        self.assertNotIn(GITLAB_SIGNING_TOKEN[len('whsec_'):], text)
        self.assertNotIn(OTHER_SIGNING_TOKEN[len('whsec_'):], text)
        (audit,) = self.db.session.query(AuditLog).filter_by(action='integration_webhook_signing_token_set').all()
        self.assertIn('***', audit.detail)
        self.assertNotIn(GITLAB_SIGNING_TOKEN[len('whsec_'):], audit.detail)
        card, _html = self.card()
        self.assertIn('data-webhook-signing-token="set"', card)
        self.assertIn(SIGNING_KEY.format(self.connection.id), card, 'the card names where it is stored')

    def test_a_malformed_token_is_refused_and_not_echoed(self):
        from models import AuditLog
        for value in (self.secret, '', 'whsec_' + 'A' * 42 + '-', 'MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw'):
            with self.subTest(value=value[:12]):
                response = self.client.post(f'/config/integrations/{self.connection.id}/webhook/signing-token',
                                            data={'signing_token': value}, follow_redirects=True)
                html = response.get_data(as_text=True)
                self.assertIsNone(self.stored())
                if value:
                    self.assertNotIn(value, html)
        self.assertIn("is not a GitLab signing token", html)
        self.assertEqual(self.db.session.query(AuditLog).filter(
            AuditLog.action.like('integration_webhook_signing_token%')).count(), 0)

    def test_our_secret_pasted_by_mistake_says_where_it_belongs(self):
        html = self.client.post(f'/config/integrations/{self.connection.id}/webhook/signing-token',
                                data={'signing_token': self.secret}, follow_redirects=True).get_data(as_text=True)
        self.assertIn('That is this dashboard', html)
        self.assertNotIn(self.secret, html)

    def test_clear_removes_it_and_is_audited(self):
        from models import AuditLog
        self.save_token(GITLAB_SIGNING_TOKEN)
        self.client.post(f'/config/integrations/{self.connection.id}/webhook/signing-token', data={'clear': '1'})
        self.assertIsNone(self.stored())
        actions = [a.action for a in self.db.session.query(AuditLog).order_by(AuditLog.id).all()
                   if a.action.startswith('integration_webhook_signing_token')]
        self.assertEqual(actions, ['integration_webhook_signing_token_set',
                                   'integration_webhook_signing_token_cleared'])
        card, _html = self.card()
        self.assertIn('data-webhook-signing-token="unset"', card)

    def test_deleting_the_connection_drops_it(self):
        self.save_token(GITLAB_SIGNING_TOKEN)
        self.assertIsNotNone(self.stored())
        connection_id = self.connection.id
        self.client.post(f'/config/integrations/{connection_id}/delete')
        from models import SystemSetting
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(SystemSetting, SIGNING_KEY.format(connection_id)))

    def test_admin_only_and_gitlab_only(self):
        from models import User
        dev = User(id='intg09sig-dev', name='dev', email='intg09sig-dev@example.com')
        dev.role = 'developer'
        self.db.session.add(dev)
        self.db.session.commit()
        response = self.client_for(dev).post(f'/config/integrations/{self.connection.id}/webhook/signing-token',
                                             data={'signing_token': GITLAB_SIGNING_TOKEN})
        self.assertIn(response.status_code, (302, 403))
        self.assertIsNone(self.stored())
        github = self.github_connection()
        self.arm(github)
        response = self.admin_client().post(f'/config/integrations/{github.id}/webhook/signing-token',
                                            data={'signing_token': GITLAB_SIGNING_TOKEN})
        self.assertEqual(response.status_code, 404)
        from models import SystemSetting
        self.assertIsNone(self.db.session.get(SystemSetting, SIGNING_KEY.format(github.id)))


class CardTextTest(_Armed):

    def test_gitlab_steps_say_secret_token_and_how_to_sign_instead(self):
        card, html = self.card()
        self.assertIn('Secret token', card)
        self.assertIn('Generate signing token', card)
        self.assertNotIn('the secret as the signing token', card)
        self.assertIn('data-webhook-signing-form', card)
        self.assertIn('name="signing_token"', card)
        self.assertIn('autocomplete="off"', card)

    def test_the_secret_box_says_secret_token(self):
        connection_id = self.connection.id
        html = self.client.post(f'/config/integrations/{connection_id}/webhook/secret').get_data(as_text=True)
        start = html.index('data-webhook-secret-box')
        box = html[start:html.index('data-webhook-url', start)]
        self.assertIn('<strong>Secret token</strong>', box)
        self.assertNotIn('as the <strong>signing token</strong>', box)

    def test_polling_and_webhooks_carry_the_guide_line(self):
        _card, html = self.card()
        polling = html[html.index('id="polling"'):html.index('id="webhooks"')]
        self.assertIn('docs/tracker-sync.md has the guide', polling)
        webhooks = html[html.index('id="webhooks"'):html.index('data-github-app-setup')]
        self.assertIn('docs/tracker-sync.md has the guide', webhooks)

    def test_the_family_is_explained_for_the_settings_guard(self):
        from services import setting_key_policy as policy
        self.assertIn(SIGNING_KEY, policy.OWN_EDITOR)


if __name__ == '__main__':
    unittest.main()
