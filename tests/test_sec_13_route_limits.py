"""SEC-13: route rate limits for /auth/login, /auth/callback and the import API, and what a Valkey outage does to them.

Limits are keyed by IP before sign-in and by API token after the token is accepted; the legacy shared API key keys by
IP. A refused request gets a JSON 429 with Retry-After on the API and the error-card page in a browser. With the
shared storage down the limits count per worker instead of answering 500.
"""
import importlib.util
import os
import uuid
from unittest.mock import MagicMock, patch

import pytest
from flask import Flask

import services.rate_limiter as rate_limiter
from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

V2_IMPORT = '/api/v2/import-scan/'
V2_REIMPORT = '/api/v2/reimport-scan/'
V3_IMPORT = '/api/v3/import-scan/'
PREFLIGHT = '/api/v3/import-scan/preflight/'
IP_A = '203.0.113.10'
IP_B = '203.0.113.20'
LEGACY_KEY = 'legacy-shared-key-for-sec13-tests'


@pytest.fixture
def api(monkeypatch):
    """App, client and two import tokens. No app context stays pushed while requests run, so `g` is per request."""
    monkeypatch.setenv('API_KEY', LEGACY_KEY)
    pg_support.reset_schema()
    from app import create_app
    app = create_app()
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False
    with app.app_context():
        from services.api_token_service import generate_api_token
        _, raw_a = generate_api_token('ci-a', scopes='import')
        _, raw_b = generate_api_token('ci-b', scopes='import')
    client = app.test_client()

    def post(url, raw, ip=IP_A):
        # Missing fields: refused with 400 after the token is accepted, before any parsing work.
        return client.post(url, data={}, content_type='multipart/form-data',
                           headers={'Authorization': f'Token {raw}'}, environ_base={'REMOTE_ADDR': ip})

    yield SimpleApi(app, client, post, raw_a, raw_b)
    from models import db
    with app.app_context():
        db.session.remove()


class SimpleApi:
    def __init__(self, app, client, post, raw_a, raw_b):
        self.app, self.client, self.post, self.raw_a, self.raw_b = app, client, post, raw_a, raw_b


@pytest.fixture
def keycloak():
    from flask import redirect
    oauth = MagicMock()
    oauth.keycloak.authorize_redirect.side_effect = lambda uri: redirect('https://keycloak.example/auth')
    oauth.keycloak.authorize_access_token.side_effect = RuntimeError('no code in this test')
    with patch('routes.auth.oauth', oauth):
        yield oauth


# -- sign-in routes: per IP, HTML card --------------------------------------------------------------------------------

@pytest.mark.parametrize('path', ['/auth/login', '/auth/callback'])
def test_sign_in_route_refuses_the_61st_request_from_one_ip(api, keycloak, path):
    codes = [api.client.get(path, environ_base={'REMOTE_ADDR': IP_A}).status_code for _ in range(60)]
    assert 429 not in codes

    refused = api.client.get(path, environ_base={'REMOTE_ADDR': IP_A}, headers={'Accept': 'text/html'})
    assert refused.status_code == 429
    assert refused.mimetype == 'text/html'
    assert 'SEC-429' in refused.get_data(as_text=True)
    assert refused.headers.get('Retry-After')

    assert api.client.get(path, environ_base={'REMOTE_ADDR': IP_B}).status_code != 429


# -- import API: per token, shared across v2 import, v2 reimport and v3 import -----------------------------------------

def test_import_bucket_refuses_the_121st_request_per_token(api):
    urls = [V2_IMPORT, V2_REIMPORT, V3_IMPORT]
    codes = [api.post(urls[i % 3], api.raw_a).status_code for i in range(120)]
    assert 429 not in codes, 'v2 import, v2 reimport and v3 import share one 120/minute bucket'

    refused = api.post(V3_IMPORT, api.raw_a)
    assert refused.status_code == 429
    assert refused.is_json
    assert 'Rate limit exceeded' in refused.get_json()['detail']
    assert refused.headers.get('Retry-After')
    with api.app.app_context():
        from models import db
        from models.dashboard import UploadRejection
        last = db.session.query(UploadRejection).order_by(UploadRejection.id.desc()).first()
        assert (last.http_status, last.error_code, last.api_token_id) == (429, 'rate_limited', None)

    # Same IP, another token: its own bucket (one CI runner's egress IP does not throttle every team behind it).
    assert api.post(V2_IMPORT, api.raw_b).status_code != 429


def test_refused_authentication_does_not_drain_a_token_bucket(api, monkeypatch):
    monkeypatch.setattr(rate_limiter, 'IMPORT_LIMIT', '3 per minute', raising=False)
    for _ in range(5):
        assert api.post(V2_IMPORT, 'sec_live_not-a-real-token').status_code == 401

    assert [api.post(V2_IMPORT, api.raw_a).status_code for _ in range(3)] == [400, 400, 400]
    assert api.post(V2_IMPORT, api.raw_a).status_code == 429


def test_preflight_has_its_own_bucket(api, monkeypatch):
    monkeypatch.setattr(rate_limiter, 'IMPORT_LIMIT', '2 per minute', raising=False)
    monkeypatch.setattr(rate_limiter, 'PREFLIGHT_LIMIT', '2 per minute', raising=False)
    assert 429 not in [api.post(V3_IMPORT, api.raw_a).status_code for _ in range(2)]

    assert 429 not in [api.post(PREFLIGHT, api.raw_a).status_code for _ in range(2)]
    assert api.post(PREFLIGHT, api.raw_a).status_code == 429
    assert api.post(V3_IMPORT, api.raw_a).status_code == 429


def test_legacy_shared_key_is_limited_per_ip(api, monkeypatch):
    monkeypatch.setattr(rate_limiter, 'IMPORT_LIMIT', '2 per minute', raising=False)
    assert [api.post(V2_IMPORT, LEGACY_KEY, ip=IP_A).status_code for _ in range(2)] == [400, 400]
    assert api.post(V2_IMPORT, LEGACY_KEY, ip=IP_A).status_code == 429
    assert api.post(V2_IMPORT, LEGACY_KEY, ip=IP_B).status_code == 400


def test_limits_are_the_module_constants():
    assert rate_limiter.LOGIN_LIMIT == '60 per minute'
    assert rate_limiter.CALLBACK_LIMIT == '60 per minute'
    assert rate_limiter.IMPORT_LIMIT == '120 per minute'
    assert rate_limiter.PREFLIGHT_LIMIT == '120 per minute'


# -- Valkey outage: count per worker, never 500 -----------------------------------------------------------------------

def _boot_worker(monkeypatch, valkey_url):
    """One worker's limiter as start-up builds it (own module copy, `init_rate_limiter`), with one limited route."""
    for name in ('VALKEY_URL', 'CACHE_REDIS_URL', 'REDIS_URL'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv('VALKEY_URL', valkey_url)
    spec = importlib.util.spec_from_file_location(f'rate_limiter_worker_{uuid.uuid4().hex}', rate_limiter.__file__)
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    app = Flask(worker.__name__)
    worker.init_rate_limiter(app)

    @app.route('/limited')
    @worker.limiter.limit('3 per minute')
    def limited():
        return 'ok'

    return app.test_client()


def test_storage_outage_counts_per_worker_instead_of_answering_500(monkeypatch):
    client = _boot_worker(monkeypatch, 'redis://127.0.0.1:1')   # nothing listens on port 1

    assert [client.get('/limited').status_code for _ in range(5)] == [200, 200, 200, 429, 429]


@pytest.mark.skipif(not os.environ.get('TEST_REDIS_URL'), reason='TEST_REDIS_URL not set')
def test_two_booted_workers_share_route_limits_on_real_redis(monkeypatch):
    url = os.environ['TEST_REDIS_URL']
    worker_a = _boot_worker(monkeypatch, url)
    worker_b = _boot_worker(monkeypatch, url)
    ip = {'REMOTE_ADDR': f'2001:db8::{uuid.uuid4().hex[:4]}'}   # fresh keys each run
    assert [(worker_a if i % 2 else worker_b).get('/limited', environ_base=ip).status_code
            for i in range(3)] == [200, 200, 200]
    assert worker_a.get('/limited', environ_base=ip).status_code == 429
    assert worker_b.get('/limited', environ_base=ip).status_code == 429
