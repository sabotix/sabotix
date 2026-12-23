"""INTG-09 part D test support: the webhook senders (how each provider signs a delivery, from its documentation,
plan §3.6) and a case with saved connections of every provider, the installation switch and an armed hook.

The senders build the headers a provider sends; the tests tamper with them. Nothing here reaches a network: the
endpoint is called through the Flask test client, and the dispatch's tracker is the HTTP-session GitLab stand-in
of the part C tests (`tests.intg02c_support.FakeGitLab`).
"""
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg02c_support import GITLAB_URL, PROJECT, FakeGitLab, PartCCase  # noqa: E402

GITLAB_HOST = 'gitlab.example.com'
TOKEN = 'glpat-intg09d-token'


def _hmac_hex(secret, payload):
    return hmac.new(secret.encode('utf-8'), payload, hashlib.sha256).hexdigest()


#: GitLab signing tokens as GitLab generates them: `whsec_` + base64 of random bytes (32 here). GitLab, not the
#: dashboard, makes this value; the administrator pastes it into the connection's Webhooks card.
GITLAB_SIGNING_TOKEN = 'whsec_' + base64.b64encode(b'intg09-gitlab-signing-key-32byte').decode('ascii')
OTHER_SIGNING_TOKEN = 'whsec_' + base64.b64encode(b'intg09-someone-elses-key-32bytes').decode('ascii')


def sign_gitlab(body, signing_token, *, webhook_id='wh-1', timestamp=None, event='Issue Hook', versions=('v1',)):
    """GitLab 19.0+ with a signing token: `webhook-signature: v1,<base64>` over `"{webhook-id}.{webhook-timestamp}.
    {body}"`, keyed with the base64 decoding of the part after `whsec_` (GitLab's webhooks page, Standard Webhooks)."""
    timestamp = str(int(time.time()) if timestamp is None else int(timestamp))
    signed = f'{webhook_id}.{timestamp}.'.encode('utf-8') + body
    key = base64.b64decode(signing_token[len('whsec_'):])
    digest = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode('ascii')
    return {'Content-Type': 'application/json', 'X-Gitlab-Event': event, 'webhook-id': webhook_id,
            'webhook-timestamp': timestamp,
            'webhook-signature': ' '.join(f'{version},{digest}' for version in versions)}


def gitlab_token_headers(secret, *, event='Issue Hook', event_uuid=None, idempotency_key=None):
    """GitLab's secret token: the dashboard's secret as `X-Gitlab-Token` (the default procedure)."""
    headers = {'Content-Type': 'application/json', 'X-Gitlab-Event': event, 'X-Gitlab-Token': secret,
               'X-Gitlab-Event-UUID': event_uuid or str(uuid.uuid4())}
    if idempotency_key:
        headers['Idempotency-Key'] = idempotency_key
    return headers


def sign_github(body, secret, *, delivery=None, event='issues', sha1_only=False):
    """GitHub: `X-Hub-Signature-256: sha256=<hex>`; `sha1_only` sends the legacy `X-Hub-Signature` alone."""
    headers = {'Content-Type': 'application/json', 'X-GitHub-Event': event,
               'X-GitHub-Delivery': delivery or str(uuid.uuid4())}
    if sha1_only:
        headers['X-Hub-Signature'] = 'sha1=' + hmac.new(secret.encode('utf-8'), body, hashlib.sha1).hexdigest()
    else:
        headers['X-Hub-Signature-256'] = 'sha256=' + _hmac_hex(secret, body)
    return headers


def sign_atlassian(body, secret, *, identifier=None, bitbucket_event=None, request_uuid=None, request_id=None):
    """Jira Cloud / Data Center and Bitbucket: `X-Hub-Signature: sha256=<hex>` over the body."""
    headers = {'Content-Type': 'application/json', 'X-Hub-Signature': 'sha256=' + _hmac_hex(secret, body)}
    if identifier:
        headers['X-Atlassian-Webhook-Identifier'] = identifier
    if bitbucket_event:
        headers['X-Event-Key'] = bitbucket_event
    if request_uuid:
        headers['X-Request-UUID'] = request_uuid
    if request_id:
        headers['X-Request-Id'] = request_id
    return headers


def basic_azure(secret, *, user='webhook'):
    """Azure DevOps service hooks: no signature; HTTP basic authentication, user `webhook`, the secret as password."""
    token = base64.b64encode(f'{user}:{secret}'.encode('utf-8')).decode('ascii')
    return {'Content-Type': 'application/json', 'Authorization': f'Basic {token}'}


# -- bodies: what each provider sends about an issue (only the fields the hint reads matter) ----------------------

def gitlab_issue_body(iid=142, *, state='closed', project=PROJECT, project_id=77, action='close'):
    return json.dumps({'object_kind': 'issue', 'event_type': 'issue',
                       'project': {'id': project_id, 'path_with_namespace': project},
                       'object_attributes': {'iid': iid, 'id': 9000 + iid, 'state': state, 'action': action,
                                             'title': 'not read'}}).encode('utf-8')


def gitlab_push_body(ref='refs/heads/main', project=PROJECT):
    return json.dumps({'object_kind': 'push', 'ref': ref, 'after': 'a' * 40,
                       'project': {'id': 77, 'path_with_namespace': project}}).encode('utf-8')


def github_issue_body(number=142, *, state='closed', repo='octo/app', action='closed'):
    return json.dumps({'action': action, 'issue': {'number': number, 'id': 9000 + number, 'state': state},
                       'repository': {'id': 77, 'full_name': repo}}).encode('utf-8')


def jira_issue_body(key='SEC-142', *, event='jira:issue_updated'):
    return json.dumps({'webhookEvent': event, 'issue': {'id': '10001', 'key': key,
                                                        'fields': {'project': {'key': key.split('-')[0]}}}}).encode()


def bitbucket_push_body():
    return json.dumps({'push': {'changes': [{'new': {'type': 'branch', 'name': 'main'}}]},
                       'repository': {'uuid': '{u}', 'full_name': 'octo/app'}}).encode('utf-8')


def azure_workitem_body(work_item=142, *, event='workitem.updated', notification_id=None, subscription=None):
    return json.dumps({'id': notification_id or str(uuid.uuid4()), 'subscriptionId': subscription or str(uuid.uuid4()),
                       'eventType': event, 'resource': {'workItemId': work_item, 'id': 9000 + work_item,
                                                        'fields': {'System.State': 'Closed'}}}).encode('utf-8')


# -- the case ---------------------------------------------------------------------------------------------------------

class WebhookCase(PartCCase):
    """A migrated schema, an admin, a GitLab stand-in and saved connections on demand; the limiter reset per test."""

    def setUp(self):
        super().setUp()
        self.use_fake_findings_service()
        self.gitlab = FakeGitLab().install(self)
        self.gitlab.projects.add(PROJECT)
        self._ip = 0
        try:
            from services.rate_limiter import limiter
            limiter.reset()
        except Exception:
            pass

    # -- fixtures --

    def save_connection(self, provider, *, host, web_url, edition='self_hosted', auth_kind='private_token',
                        name=None, issues=True, enabled=True, **columns):
        from models.native import NativeIntegrationConnection
        from services.integrations.connections import secret_key_for
        row = NativeIntegrationConnection(provider=provider, edition=edition, name=name or f'{provider} {host}',
                                          web_url=web_url, host=host, auth_kind=auth_kind, enabled=enabled,
                                          issues_enabled=issues, scm_enabled=provider == 'bitbucket', **columns)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = secret_key_for(row.id)
        self.db.session.commit()
        self.app.config['SETTINGS_SERVICE'].set(row.secret_setting_key, TOKEN, is_secret=True)
        return row

    def gitlab_connection(self, **columns):
        return self.save_connection('gitlab', host=GITLAB_HOST, web_url=GITLAB_URL, **columns)

    def github_connection(self, **columns):
        return self.save_connection('github', host='github.com', web_url='https://github.com', edition='cloud',
                                    auth_kind='pat', **columns)

    def jira_cloud_connection(self, **columns):
        return self.save_connection('jira', host='octo.atlassian.net', web_url='https://octo.atlassian.net',
                                    edition='cloud', auth_kind='basic_email_token', username='bot@octo.example',
                                    **columns)

    def jira_dc_connection(self, **columns):
        return self.save_connection('jira', host='jira.corp.example', web_url='https://jira.corp.example',
                                    edition='self_hosted', auth_kind='pat', **columns)

    def bitbucket_cloud_connection(self, **columns):
        return self.save_connection('bitbucket', host='bitbucket.org', web_url='https://bitbucket.org/octo',
                                    edition='cloud', auth_kind='bitbucket_api_token', issues=False, **columns)

    def bitbucket_dc_connection(self, **columns):
        return self.save_connection('bitbucket', host='bitbucket.corp.example',
                                    web_url='https://bitbucket.corp.example', edition='self_hosted',
                                    auth_kind='bitbucket_http_token', issues=False, **columns)

    def azure_connection(self, **columns):
        return self.save_connection('azure_devops', host='dev.azure.com', web_url='https://dev.azure.com/octo',
                                    edition='cloud', auth_kind='basic_pat', **columns)

    def set_inbound(self, on):
        self.app.config['SETTINGS_SERVICE'].set('INTEGRATION_WEBHOOKS_ENABLED', 'true' if on else 'false')

    def arm(self, connection, *, enabled=True, scan_trigger=False, signing_token=None):
        """Generate the connection's secret and public id and turn its switch on; (secret, path). `signing_token`
        stores a GitLab signing token too, as the card's signing-token field does."""
        from services.integrations import connections
        from services.integrations.webhooks import service as webhooks
        secret = webhooks.generate_secret(connection)
        if signing_token:
            connections.store_webhook_signing_token(connection, signing_token)
        connection.webhook_enabled = enabled
        connection.webhook_scan_trigger = scan_trigger
        self.db.session.commit()
        return secret, f'/integrations/webhooks/{connection.webhook_public_id}'

    def connection_row(self, connection_id):
        from models.native import NativeIntegrationConnection
        self.db.session.expire_all()
        return self.db.session.get(NativeIntegrationConnection, connection_id)

    def fresh_ip(self):
        self._ip += 1
        return f'10.{(self._ip >> 16) & 255}.{(self._ip >> 8) & 255}.{self._ip & 255}'

    def post(self, path, body, headers, *, ip=None):
        client = self.app.test_client()
        return client.post(path, data=body, headers=headers, environ_base={'REMOTE_ADDR': ip or self.fresh_ip()})

    def admin_client(self):
        return self.client_for(self.admin)

    def hooks(self, **filters):
        from models.native import NativeLifecycleOutbox
        self.db.session.expire_all()
        return (self.db.session.query(NativeLifecycleOutbox).filter_by(destination='webhook_event', **filters)
                .order_by(NativeLifecycleOutbox.id).all())
