"""INTG-09 part D: the inbound webhook endpoint `POST /integrations/webhooks/<public_id>` (plan §3.6; K32 a: it
ships switched off; K38 a: Azure DevOps with basic authentication and a warning).

- Each provider's verifier: a good delivery is queued (202), a forged or tampered one is refused (401), a replay is a
  duplicate (200), a GitLab signed delivery's timestamp outside our 300 s window is refused, GitHub's SHA-1 header alone
  is refused, Azure's basic credential is checked on user name and password.
- 404 alike when the installation switch is off, the connection's switch is off, the connection is disabled or the
  id is unknown: the answer never says which.
- A body over 1 MiB is 413 before it is parsed; more than 120 deliveries a minute from one address, or to one hook,
  is 429.
- An event that is not read (ping, a comment) is 202 `ignored`; a push without the scan switch likewise.
- Rejections and deliveries are counted on the connection row (today's counters, the last rejection); no row per
  rejection.
- The secret: written once under `INTEGRATION_CONNECTION_<id>_WEBHOOK_SECRET`, shown once, never in a log, never in
  an audit detail, never on the page afterwards; a rotation invalidates the old one at once; the public id is 32 hex
  characters of randomness, not the connection's number.
- Jira Data Center's secret support is not confirmed (plan §9 J-DC): the switch is refused for such a connection.
"""
import json
import logging
import re
import time
import unittest

from tests.intg09_webhook_support import (GITLAB_SIGNING_TOKEN, OTHER_SIGNING_TOKEN, PROJECT, WebhookCase,
                                          azure_workitem_body, basic_azure, bitbucket_push_body, github_issue_body,
                                          gitlab_issue_body, gitlab_push_body, gitlab_token_headers, jira_issue_body,
                                          sign_atlassian, sign_github, sign_gitlab)


class _Armed(WebhookCase):

    def setUp(self):
        super().setUp()
        self.set_inbound(True)


class GitLabVerifierTest(_Armed):

    def setUp(self):
        super().setUp()
        self.connection = self.gitlab_connection()
        self.secret, self.path = self.arm(self.connection, signing_token=GITLAB_SIGNING_TOKEN)
        self.token = GITLAB_SIGNING_TOKEN

    def test_a_signed_delivery_is_queued_once(self):
        body = gitlab_issue_body()
        response = self.post(self.path, body, sign_gitlab(body, self.token, webhook_id='d-1'))
        self.assertEqual((response.status_code, response.get_json()), (202, {'status': 'queued'}))
        (row,) = self.hooks()
        self.assertEqual((row.event_type, row.event_key), ('webhook_issue', f'webhook:{self.connection.id}:d-1'))
        payload = json.loads(row.payload_json)
        self.assertEqual(payload['number'], '142')
        self.assertIn(PROJECT, payload['project_refs'])
        self.assertNotIn('closed', json.dumps(payload), 'the body\'s state is never carried (D7)')
        self.assertNotIn('title', json.dumps(payload))
        connection = self.connection_row(self.connection.id)
        self.assertEqual((connection.webhook_last_event, connection.webhook_last_outcome), ('Issue Hook', 'queued'))
        self.assertEqual(connection.webhook_day_processed, 0)
        self.assertEqual(connection.webhook_day_ignored, 0)

    def test_a_replay_is_a_duplicate(self):
        body = gitlab_issue_body()
        headers = sign_gitlab(body, self.token, webhook_id='d-2')
        self.assertEqual(self.post(self.path, body, headers).status_code, 202)
        response = self.post(self.path, body, headers)
        self.assertEqual((response.status_code, response.get_json()), (200, {'status': 'duplicate'}))
        self.assertEqual(len(self.hooks()), 1)

    def test_any_matching_v1_signature_passes(self):
        body = gitlab_issue_body()
        headers = sign_gitlab(body, self.token, webhook_id='d-3')
        headers['webhook-signature'] = 'v1,AAAA ' + headers['webhook-signature']
        self.assertEqual(self.post(self.path, body, headers).status_code, 202)

    def test_a_tampered_body_is_refused(self):
        body = gitlab_issue_body()
        headers = sign_gitlab(body, self.token, webhook_id='d-4')
        response = self.post(self.path, body.replace(b'"iid": 142', b'"iid": 143'), headers)
        self.assertEqual((response.status_code, response.get_json()), (401, {'status': 'rejected'}))
        self.assertEqual(self.hooks(), [])
        connection = self.connection_row(self.connection.id)
        self.assertEqual((connection.webhook_day_rejected, connection.webhook_rejected_reason), (1, 'bad_signature'))
        self.assertIsNotNone(connection.webhook_rejected_at)

    def test_a_forged_signature_is_refused(self):
        body = gitlab_issue_body()
        self.assertEqual(self.post(self.path, body, sign_gitlab(body, OTHER_SIGNING_TOKEN, webhook_id='d-5')).status_code,
                         401)

    def test_a_timestamp_outside_the_window_is_refused(self):
        body = gitlab_issue_body()
        old = sign_gitlab(body, self.token, webhook_id='d-6', timestamp=time.time() - 301)
        self.assertEqual(self.post(self.path, body, old).status_code, 401)
        self.assertEqual(self.connection_row(self.connection.id).webhook_rejected_reason, 'stale_timestamp')
        future = sign_gitlab(body, self.token, webhook_id='d-7', timestamp=time.time() + 301)
        self.assertEqual(self.post(self.path, body, future).status_code, 401)
        recent = sign_gitlab(body, self.token, webhook_id='d-8', timestamp=time.time() - 200)
        self.assertEqual(self.post(self.path, body, recent).status_code, 202)

    def test_the_legacy_token_header_passes_only_without_a_signature(self):
        body = gitlab_issue_body()
        response = self.post(self.path, body, gitlab_token_headers(self.secret, idempotency_key='idem-1'))
        self.assertEqual(response.status_code, 202)
        (row,) = self.hooks()
        self.assertEqual(row.event_key, f'webhook:{self.connection.id}:idem-1')
        # The token header is ignored when a signature is present (D10): a wrong signature with the right token fails.
        headers = sign_gitlab(body, OTHER_SIGNING_TOKEN, webhook_id='d-9')
        headers['X-Gitlab-Token'] = self.secret
        self.assertEqual(self.post(self.path, body, headers).status_code, 401)
        self.assertEqual(self.post(self.path, body, gitlab_token_headers('whsec_other')).status_code, 401)

    def test_without_an_id_header_the_body_hash_is_the_delivery_id(self):
        body = gitlab_issue_body()
        headers = gitlab_token_headers(self.secret)
        headers.pop('X-Gitlab-Event-UUID')
        self.assertEqual(self.post(self.path, body, headers).status_code, 202)
        self.assertEqual(self.post(self.path, body, headers).status_code, 200)
        (row,) = self.hooks()
        self.assertRegex(row.event_key, rf'^webhook:{self.connection.id}:sha256:[0-9a-f]{{64}}$')

    def test_no_signature_and_no_token_is_refused(self):
        body = gitlab_issue_body()
        response = self.post(self.path, body, {'Content-Type': 'application/json', 'X-Gitlab-Event': 'Issue Hook'})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.connection_row(self.connection.id).webhook_rejected_reason, 'missing_signature')

    def test_events_that_are_not_read_are_ignored_cheaply(self):
        body = json.dumps({'object_kind': 'note', 'project': {'id': 77, 'path_with_namespace': PROJECT}}).encode()
        response = self.post(self.path, body, sign_gitlab(body, self.token, webhook_id='d-10', event='Note Hook'))
        self.assertEqual((response.status_code, response.get_json()), (202, {'status': 'ignored'}))
        self.assertEqual(self.hooks(), [])
        connection = self.connection_row(self.connection.id)
        self.assertEqual((connection.webhook_day_ignored, connection.webhook_last_outcome), (1, 'ignored'))

    def test_a_push_is_ignored_while_the_scan_switch_is_off(self):
        body = gitlab_push_body()
        response = self.post(self.path, body, sign_gitlab(body, self.token, webhook_id='d-11', event='Push Hook'))
        self.assertEqual(response.get_json(), {'status': 'ignored'})
        self.assertEqual(self.hooks(), [])

    def test_a_malformed_body_is_rejected_after_the_signature(self):
        body = b'not json'
        response = self.post(self.path, body, sign_gitlab(body, self.token, webhook_id='d-12'))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.connection_row(self.connection.id).webhook_rejected_reason, 'malformed_body')


class GitHubVerifierTest(_Armed):

    def setUp(self):
        super().setUp()
        self.connection = self.github_connection()
        self.secret, self.path = self.arm(self.connection)

    def test_sha256_good_tampered_forged_and_replayed(self):
        body = github_issue_body()
        headers = sign_github(body, self.secret, delivery='gh-1')
        self.assertEqual(self.post(self.path, body, headers).status_code, 202)
        self.assertEqual(self.post(self.path, body, headers).status_code, 200)
        self.assertEqual(self.post(self.path, body + b' ', headers).status_code, 401)
        self.assertEqual(self.post(self.path, body, sign_github(body, 'whsec_x', delivery='gh-2')).status_code, 401)
        (row,) = self.hooks()
        self.assertEqual(row.event_key, f'webhook:{self.connection.id}:gh-1')
        self.assertEqual(json.loads(row.payload_json)['project_refs'], ['octo/app', '77'])

    def test_the_sha1_header_alone_is_refused(self):
        body = github_issue_body()
        response = self.post(self.path, body, sign_github(body, self.secret, delivery='gh-3', sha1_only=True))
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.connection_row(self.connection.id).webhook_rejected_reason, 'sha1_refused')

    def test_ping_is_ignored(self):
        body = b'{"zen": "Keep it logically awesome.", "hook_id": 1}'
        response = self.post(self.path, body, sign_github(body, self.secret, delivery='gh-4', event='ping'))
        self.assertEqual(response.get_json(), {'status': 'ignored'})


class AtlassianVerifierTest(_Armed):

    def test_jira_cloud_good_tampered_forged_and_replayed(self):
        connection = self.jira_cloud_connection()
        secret, path = self.arm(connection)
        body = jira_issue_body()
        headers = sign_atlassian(body, secret, identifier='atl-1')
        self.assertEqual(self.post(path, body, headers).status_code, 202)
        self.assertEqual(self.post(path, body, headers).status_code, 200)
        self.assertEqual(self.post(path, body + b' ', headers).status_code, 401)
        self.assertEqual(self.post(path, body, sign_atlassian(body, 'whsec_x', identifier='atl-2')).status_code, 401)
        (row,) = self.hooks()
        self.assertEqual(row.event_key, f'webhook:{connection.id}:atl-1')
        self.assertEqual(json.loads(row.payload_json)['number'], 'SEC-142')

    def test_jira_cloud_other_events_are_ignored(self):
        connection = self.jira_cloud_connection()
        secret, path = self.arm(connection)
        body = jira_issue_body(event='comment_created')
        self.assertEqual(self.post(path, body, sign_atlassian(body, secret, identifier='atl-3')).get_json(),
                         {'status': 'ignored'})

    def test_jira_data_center_cannot_be_armed_while_its_secret_support_is_unconfirmed(self):
        from services.integrations.webhooks import service as webhooks
        connection = self.jira_dc_connection()
        self.assertFalse(webhooks.JIRA_DC_SIGNED_WEBHOOKS)
        ok, _reason = webhooks.can_accept(connection)
        self.assertFalse(ok)
        secret, path = self.arm(connection)                # the flag is forced on the row by the test
        body = jira_issue_body()
        self.assertEqual(self.post(path, body, sign_atlassian(body, secret)).status_code, 404)
        client = self.admin_client()
        response = client.post(f'/config/integrations/{connection.id}/webhook', data={'webhook_enabled': '1'})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(any('Data Center' in text for _c, text in self.flashes(client)))

    def test_bitbucket_cloud_and_data_center_push(self):
        from services.integrations.webhooks import service as webhooks
        for connection, kwargs, event in ((self.bitbucket_cloud_connection(), {'request_uuid': 'bb-1'}, 'repo:push'),
                                          (self.bitbucket_dc_connection(), {'request_id': 'bb-2'},
                                           'repo:refs_changed')):
            with self.subTest(connection.edition):
                secret, path = self.arm(connection, scan_trigger=True)
                body = bitbucket_push_body()
                headers = sign_atlassian(body, secret, bitbucket_event=event, **kwargs)
                self.assertEqual(self.post(path, body, headers).status_code, 202)
                self.assertEqual(self.post(path, body, headers).status_code, 200)
                self.assertEqual(self.post(path, body + b' ', headers).status_code, 401)
                self.assertEqual(self.post(path, body, sign_atlassian(body, 'whsec_x', bitbucket_event=event,
                                                                      **kwargs)).status_code, 401)
        rows = self.hooks()
        self.assertEqual([r.event_type for r in rows], [webhooks.EVENT_PUSH, webhooks.EVENT_PUSH])
        self.assertEqual({r.event_key.split(':')[-1] for r in rows}, {'bb-1', 'bb-2'})


class AzureVerifierTest(_Armed):

    def setUp(self):
        super().setUp()
        self.connection = self.azure_connection()
        self.secret, self.path = self.arm(self.connection)

    def test_basic_credential_good_wrong_password_wrong_user_and_missing(self):
        body = azure_workitem_body(notification_id='n-1', subscription='s-1')
        self.assertEqual(self.post(self.path, body, basic_azure(self.secret)).status_code, 202)
        self.assertEqual(self.post(self.path, body, basic_azure(self.secret)).status_code, 200)
        self.assertEqual(self.post(self.path, body, basic_azure('whsec_x')).status_code, 401)
        self.assertEqual(self.post(self.path, body, basic_azure(self.secret, user='other')).status_code, 401)
        self.assertEqual(self.post(self.path, body, {'Content-Type': 'application/json'}).status_code, 401)
        self.assertEqual(self.post(self.path, body, {'Content-Type': 'application/json',
                                                     'Authorization': 'Bearer ' + self.secret}).status_code, 401)
        (row,) = self.hooks()
        self.assertEqual(row.event_key, f'webhook:{self.connection.id}:n-1:s-1')
        self.assertEqual(json.loads(row.payload_json)['number'], '142')

    def test_the_card_warns_that_the_delivery_is_not_signed(self):
        html = self.admin_client().get(f'/config/integrations/{self.connection.id}/edit').get_data(as_text=True)
        self.assertIn('id="webhooks"', html)
        start = html.index('id="webhooks"')
        card = html[start:html.index('data-github-app-setup', start)]
        self.assertIn('carry no signature', card)
        self.assertIn('basic authentication', card)


class GateTest(WebhookCase):
    """404, the same answer, whichever gate is shut."""

    def test_installation_switch_off(self):
        connection = self.gitlab_connection()
        secret, path = self.arm(connection)
        body = gitlab_issue_body()
        response = self.post(path, body, gitlab_token_headers(secret, idempotency_key='g-1'))
        self.assertEqual((response.status_code, response.get_json()), (404, {'status': 'not_found'}))
        self.assertEqual(self.hooks(), [])
        self.assertIsNone(self.connection_row(connection.id).webhook_rejected_at, 'nothing is counted behind a gate')

    def test_connection_switch_off_disabled_connection_and_unknown_id_answer_alike(self):
        self.set_inbound(True)
        connection = self.gitlab_connection()
        secret, path = self.arm(connection, enabled=False)
        body = gitlab_issue_body()
        answers = [self.post(path, body, gitlab_token_headers(secret, idempotency_key='g-2'))]
        connection.webhook_enabled = True
        connection.enabled = False
        self.db.session.commit()
        answers.append(self.post(path, body, gitlab_token_headers(secret, idempotency_key='g-3')))
        answers.append(self.post('/integrations/webhooks/' + 'f' * 32, body,
                                 gitlab_token_headers(secret, idempotency_key='g-4')))
        answers.append(self.post(f'/integrations/webhooks/{connection.id}', body,
                                 gitlab_token_headers(secret, idempotency_key='g-5')))
        for response in answers:
            self.assertEqual((response.status_code, response.get_data()), (404, answers[0].get_data()))
        self.assertEqual(self.hooks(), [])

    def test_a_connection_without_a_secret_is_not_found(self):
        self.set_inbound(True)
        connection = self.gitlab_connection(webhook_enabled=True, webhook_public_id='a' * 32)
        body = gitlab_issue_body()
        self.assertEqual(self.post('/integrations/webhooks/' + 'a' * 32, body,
                                   gitlab_token_headers('anything')).status_code, 404)

    def test_get_is_not_served(self):
        self.set_inbound(True)
        connection = self.gitlab_connection()
        _secret, path = self.arm(connection)
        self.assertEqual(self.app.test_client().get(path).status_code, 405)


class LimitsTest(_Armed):

    def test_a_body_over_one_mebibyte_is_refused_before_parsing(self):
        from services.integrations.webhooks.service import WEBHOOK_MAX_BYTES
        connection = self.gitlab_connection()
        secret, path = self.arm(connection)
        self.assertEqual(WEBHOOK_MAX_BYTES, 1024 * 1024)
        body = b'{"object_kind": "issue", "pad": "' + b'x' * WEBHOOK_MAX_BYTES + b'"}'
        response = self.post(path, body, gitlab_token_headers(secret, idempotency_key='l-1'))
        self.assertEqual((response.status_code, response.get_json()), (413, {'status': 'too_large'}))
        self.assertEqual(self.connection_row(connection.id).webhook_rejected_reason, 'too_large')
        frame = b'{"object_kind": "issue", "pad": "' + b'"}'
        exact = b'{"object_kind": "issue", "pad": "' + b'x' * (WEBHOOK_MAX_BYTES - len(frame)) + b'"}'
        self.assertEqual(len(exact), WEBHOOK_MAX_BYTES)
        self.assertEqual(self.post(path, exact, gitlab_token_headers(secret, idempotency_key='l-2')).status_code, 202)

    def test_more_than_120_a_minute_from_one_address_is_429(self):
        from services.integrations.webhooks.service import WEBHOOK_LIMIT
        self.assertEqual(WEBHOOK_LIMIT, '120 per minute')
        path = '/integrations/webhooks/' + 'b' * 32
        ip = self.fresh_ip()
        statuses = [self.post(path, b'{}', {'Content-Type': 'application/json'}, ip=ip).status_code
                    for _ in range(121)]
        self.assertEqual(statuses[:120], [404] * 120)
        self.assertEqual(statuses[120], 429)

    def test_more_than_120_a_minute_to_one_hook_is_429_whatever_the_address(self):
        path = '/integrations/webhooks/' + 'c' * 32
        statuses = [self.post(path, b'{}', {'Content-Type': 'application/json'}).status_code for _ in range(121)]
        self.assertEqual(statuses[:120], [404] * 120)
        self.assertEqual(statuses[120], 429)


class SecretTest(_Armed):

    def test_generate_shows_once_stores_write_only_and_audits_stars(self):
        from models import AuditLog, SystemSetting
        connection = self.gitlab_connection()
        client = self.admin_client()
        with self.assertLogs(level=logging.DEBUG) as logs:
            response = client.post(f'/config/integrations/{connection.id}/webhook/secret', follow_redirects=False)
            self.assertEqual(response.status_code, 200)
            page = response.get_data(as_text=True)
            shown = re.search(r'data-webhook-secret-once>(whsec_[A-Za-z0-9_-]{40,})<', page)
            self.assertIsNotNone(shown, 'the secret is shown once, in the card')
            secret = shown.group(1)
            row = self.connection_row(connection.id)
            connection.webhook_enabled = True
            self.db.session.commit()
            # A refused and an accepted delivery both log a line; neither carries the secret.
            body = gitlab_issue_body()
            self.post(f'/integrations/webhooks/{row.webhook_public_id}', body, sign_gitlab(body, OTHER_SIGNING_TOKEN))
            self.post(f'/integrations/webhooks/{row.webhook_public_id}', body, gitlab_token_headers(secret))
        self.assertEqual(row.webhook_secret_setting_key, f'INTEGRATION_CONNECTION_{connection.id}_WEBHOOK_SECRET')
        self.assertRegex(row.webhook_public_id, r'^[0-9a-f]{32}$')
        self.assertNotEqual(row.webhook_public_id, str(connection.id))
        self.assertIsNotNone(row.webhook_secret_rotated_at)
        setting = self.db.session.get(SystemSetting, row.webhook_secret_setting_key)
        self.assertEqual((setting.value, setting.is_secret), (secret, True))
        self.assertNotIn(secret, '\n'.join(logs.output))
        (audit,) = self.db.session.query(AuditLog).filter_by(action='integration_webhook_secret_rotated').all()
        self.assertIn('***', audit.detail)
        self.assertNotIn(secret, audit.detail)
        self.assertIn(f'/integrations/webhooks/{row.webhook_public_id}', page)
        again = client.get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        self.assertNotIn(secret, again)
        self.assertIn(row.webhook_public_id, again)
        self.assertIn(row.webhook_secret_setting_key, again, 'the page names where it is stored')

    def test_the_settings_page_never_shows_the_family(self):
        connection = self.gitlab_connection()
        secret, _path = self.arm(connection)
        client = self.admin_client()
        page = client.get('/config/integrations/').get_data(as_text=True)    # the tab is gone (part D); the list is its successor
        self.assertNotIn(secret, page)
        # INTG-SCM-TAB-RETIRE-01 part A (87cd344d): the installation switch moved to the Connected features page
        features = client.get('/config/connected-features').get_data(as_text=True)
        self.assertNotIn(secret, features)
        self.assertIn('INTEGRATION_WEBHOOKS_ENABLED', features, 'the installation switch is on the Connected features page')

    def test_rotation_invalidates_the_old_secret_at_once_and_keeps_the_public_id(self):
        connection = self.gitlab_connection()
        old, path = self.arm(connection)
        public_id = connection.webhook_public_id
        client = self.admin_client()
        response = client.post(f'/config/integrations/{connection.id}/webhook/secret')
        new = re.search(r'data-webhook-secret-once>(whsec_[A-Za-z0-9_-]+)<', response.get_data(as_text=True)).group(1)
        self.assertNotEqual(old, new)
        self.assertEqual(self.connection_row(connection.id).webhook_public_id, public_id)
        body = gitlab_issue_body()
        self.assertEqual(self.post(path, body, gitlab_token_headers(old, idempotency_key='r-1')).status_code, 401)
        self.assertEqual(self.post(path, body, gitlab_token_headers(new, idempotency_key='r-2')).status_code, 202)

    def test_a_rejection_logs_no_secret_and_no_body(self):
        connection = self.gitlab_connection()
        secret, path = self.arm(connection)
        body = gitlab_issue_body()
        with self.assertLogs(level=logging.DEBUG) as logs:
            self.post(path, body, gitlab_token_headers('whsec_forged', idempotency_key='log-1'))
            self.post(path, body, gitlab_token_headers(secret, idempotency_key='log-2'))
        text = '\n'.join(logs.output)
        self.assertNotIn(secret, text)
        self.assertNotIn('whsec_forged', text)
        self.assertNotIn('path_with_namespace', text, 'the body is not logged')
        self.assertNotIn(connection.webhook_public_id, text, 'the public id is shortened in the log')
        self.assertIn(connection.webhook_public_id[:6], text)

    def test_the_switch_needs_a_secret_and_is_audited(self):
        from models import AuditLog
        connection = self.gitlab_connection()
        client = self.admin_client()
        client.post(f'/config/integrations/{connection.id}/webhook', data={'webhook_enabled': '1'})
        self.assertFalse(self.connection_row(connection.id).webhook_enabled, 'no secret yet')
        self.arm(connection, enabled=False)
        client.post(f'/config/integrations/{connection.id}/webhook', data={'webhook_enabled': '1'})
        self.assertTrue(self.connection_row(connection.id).webhook_enabled)
        client.post(f'/config/integrations/{connection.id}/webhook', data={})
        self.assertFalse(self.connection_row(connection.id).webhook_enabled)
        actions = [a.action for a in self.db.session.query(AuditLog).order_by(AuditLog.id).all()
                   if a.action.startswith('integration_webhook_')]
        self.assertEqual(actions, ['integration_webhook_enabled', 'integration_webhook_disabled'])

    def test_the_routes_are_admin_only(self):
        from models import User
        connection = self.gitlab_connection()
        dev = User(id='intg09d-dev', name='dev', email='intg09d-dev@example.com')
        dev.role = 'developer'
        self.db.session.add(dev)
        self.db.session.commit()
        client = self.client_for(dev)
        for path in ('webhook', 'webhook/secret', 'webhook/scan-trigger'):
            with self.subTest(path):
                response = client.post(f'/config/integrations/{connection.id}/{path}', data={})
                self.assertIn(response.status_code, (302, 403))
        self.assertIsNone(self.connection_row(connection.id).webhook_public_id)


class HostileInputTest(_Armed):
    """Hostile but unauthenticated or signed input answers 401 or 400, never 500 (WEBHOOK-HOSTILE-HEADER): a latin-1
    header value is not ASCII, and a signed body of nested brackets is not parseable JSON."""

    NON_ASCII = 'sha256=\u00e9\u00e9'

    def _verdict(self, provider, headers, secret='whsec_x', signing_token=None):
        from werkzeug.datastructures import Headers

        from services.integrations.webhooks import verify
        return verify.verify(provider, secret, Headers(headers), b'{}', signing_token=signing_token)

    def test_github_non_ascii_digest_is_a_bad_signature(self):
        from services.integrations.webhooks.verify import BAD_SIGNATURE, Verdict
        self.assertEqual(self._verdict('github', {'X-Hub-Signature-256': self.NON_ASCII}),
                         Verdict(False, BAD_SIGNATURE))

    def test_jira_and_bitbucket_non_ascii_digest_is_a_bad_signature(self):
        from services.integrations.webhooks.verify import BAD_SIGNATURE, Verdict
        for provider in ('jira', 'bitbucket'):
            with self.subTest(provider):
                self.assertEqual(self._verdict(provider, {'X-Hub-Signature': self.NON_ASCII}),
                                 Verdict(False, BAD_SIGNATURE))

    def test_gitlab_non_ascii_token_and_signature_are_bad_signatures(self):
        from services.integrations.webhooks.verify import BAD_SIGNATURE, Verdict
        self.assertEqual(self._verdict('gitlab', {'X-Gitlab-Token': '\u00e9\u00e9'}), Verdict(False, BAD_SIGNATURE))
        headers = {'webhook-signature': 'v1,\u00e9\u00e9', 'webhook-id': 'x', 'webhook-timestamp': str(int(time.time()))}
        self.assertEqual(self._verdict('gitlab', headers, signing_token=GITLAB_SIGNING_TOKEN),
                         Verdict(False, BAD_SIGNATURE))

    def test_azure_non_ascii_credential_is_refused(self):
        verdict = self._verdict('azure_devops', {'Authorization': 'Basic \u00e9\u00e9'})
        self.assertFalse(verdict)
        self.assertEqual(verdict.reason, 'bad_credentials')

    def test_an_empty_sha256_header_is_a_bad_signature(self):
        from services.integrations.webhooks.verify import BAD_SIGNATURE, Verdict
        self.assertEqual(self._verdict('github', {'X-Hub-Signature-256': ''}), Verdict(False, BAD_SIGNATURE))
        self.assertEqual(self._verdict('github', {'X-Hub-Signature-256': 'sha256='}), Verdict(False, BAD_SIGNATURE))

    def test_the_route_answers_401_and_counts_a_non_ascii_signature(self):
        connection = self.github_connection()
        secret, path = self.arm(connection)
        body = github_issue_body()
        for name, header in (('github', {'X-Hub-Signature-256': self.NON_ASCII}),
                             ('empty', {'X-Hub-Signature-256': ''})):
            with self.subTest(name):
                before = self.connection_row(connection.id).webhook_day_rejected
                response = self.post(path, body, {'Content-Type': 'application/json', **header})
                self.assertEqual((response.status_code, response.get_json()), (401, {'status': 'rejected'}))
                row = self.connection_row(connection.id)
                self.assertEqual((row.webhook_day_rejected, row.webhook_rejected_reason), (before + 1, 'bad_signature'))
        self.assertEqual(self.hooks(), [])

    def test_the_route_answers_401_for_a_non_ascii_atlassian_signature(self):
        connection = self.jira_cloud_connection()
        secret, path = self.arm(connection)
        response = self.post(path, jira_issue_body(), {'Content-Type': 'application/json',
                                                       'X-Hub-Signature': self.NON_ASCII})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.connection_row(connection.id).webhook_day_rejected, 1)

    def test_a_signed_deeply_nested_body_is_malformed_not_500(self):
        connection = self.github_connection()
        secret, path = self.arm(connection)
        body = b'[' * 100000
        response = self.post(path, body, sign_github(body, secret, delivery='gh-deep'))
        self.assertEqual((response.status_code, response.get_json()), (400, {'status': 'malformed'}))
        row = self.connection_row(connection.id)
        self.assertEqual((row.webhook_day_rejected, row.webhook_rejected_reason), (1, 'malformed_body'))
        self.assertEqual(self.hooks(), [])


if __name__ == '__main__':
    unittest.main()
