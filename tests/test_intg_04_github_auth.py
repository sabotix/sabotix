"""INTG-04 part A: GitHub's credential (plan §3.1, §3.2, §3.7), against a GitHub-shaped server on 127.0.0.1.

- The provider row: three editions and their API addresses (github.com, `api.<subdomain>.ghe.com`, `<host>/api/v3`),
  App and PAT credential kinds, `x-access-token`, SCM only; `www.github.com` belongs to `github.com`.
- The private key (D2): PEM, RSA, unencrypted, at most 64 KiB; a refusal names a reason, never a part of the key; the
  page's fingerprint is GitHub's (SHA-256 of the public key, base64).
- The JWT (D3, D17): RS256, `iat` 60 s back, `exp` 9 minutes ahead, `iss` the App ID as a number or the Client ID as
  text; the fake server verifies it with the test's public key through `cryptography`.
- Installation tokens (D5, D6): narrowed to Metadata/Contents/Pull requests read (or one repository's Contents for a
  runner), kept in this process, reused until 5 minutes before they expire, minted again for a new key.
- The connection test's steps for an App and for a token; 401, 404 installation, a plain 403, rate limits and their
  cool-down; no redirect followed; GitHub's headers on every request and requests' own User-Agent.
- The key, the JWT and the tokens are in no log line, sentence or repr, even when GitHub's answer quotes them.
"""
import logging
import os
import re
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from tests.integrations.fake_github import FakeGitHubServer, app_key, verify_jwt

APP_ID = '1234567'
CLIENT_ID = 'Iv23liEXAMPLE0000000'
INSTALLATION_ID = 78412233
PAT = 'github_pat_11INTG04FAKE0000000000_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRS'
CLASSIC_PAT = 'ghp_INTG04FAKEclassic'
SECRET_TEXT = 'INTG04A-PROVIDER-BODY-TEXT'


def _quiet_proxies(test_case):
    """No proxy from the developer's shell: the server is on loopback."""
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


def pem_lines(pem):
    return [line for line in pem.splitlines() if line and not line.startswith('-----')]


def connection(api_url, *, auth_kind='github_app', app_id=APP_ID, installation_id=INSTALLATION_ID, edition='cloud',
               connection_id=401, web_url='https://github.com', updated_at=None):
    return SimpleNamespace(provider='github', id=connection_id, key=str(connection_id), edition=edition,
                           web_url=web_url, api_url=api_url, effective_api_url=api_url, auth_kind=auth_kind,
                           app_id=app_id, installation_id=installation_id, ca_bundle_pem=None, legacy=False,
                           updated_at=updated_at or datetime(2026, 10, 4, 9, 0))


class _State(unittest.TestCase):
    """Every test starts with no cached token and no cool-down, and leaves none behind."""

    def setUp(self):
        from services.integrations import github_app
        from services.integrations.scm import github
        github_app.forget_tokens()
        github.reset_pacing()
        self.addCleanup(github_app.forget_tokens)
        self.addCleanup(github.reset_pacing)
        # The pacing's 0.1 s between requests is checked on its own; here it would only slow the tests down.
        patcher = patch('services.integrations.scm.github.MIN_INTERVAL_SECONDS', 0)
        patcher.start()
        self.addCleanup(patcher.stop)


class ProviderRowTest(unittest.TestCase):

    def test_githubs_row(self):
        from services.integrations.providers import provider
        spec = provider('github')
        self.assertEqual((spec.enabled, spec.editions, spec.auth_kinds, spec.cloud_web_url, spec.clone_username,
                          spec.capabilities),
                         (True, ('cloud', 'ghe_com', 'self_hosted'), ('github_app', 'pat'), 'https://github.com',
                          'x-access-token', frozenset({'scm'})))
        import importlib
        module, _, name = spec.scm_class.rpartition('.')
        self.assertTrue(hasattr(importlib.import_module(module), name))

    def test_the_three_api_addresses(self):
        from services.integrations.providers import api_url
        self.assertEqual(api_url('github', 'cloud', 'https://anything.example'), 'https://api.github.com')
        self.assertEqual(api_url('github', 'ghe_com', 'https://octocorp.ghe.com/'), 'https://api.octocorp.ghe.com')
        self.assertEqual(api_url('github', 'self_hosted', 'https://ghe.corp.example/'),
                         'https://ghe.corp.example/api/v3')
        with self.assertRaises(ValueError):
            api_url('github', 'ghe_com', 'https://ghe.corp.example')
        # GitLab's rule is unchanged.
        self.assertEqual(api_url('gitlab', 'self_hosted', 'https://git.example.com/gitlab/'),
                         'https://git.example.com/gitlab/api/v4')

    def test_the_ghe_com_host_rule(self):
        from services.integrations.providers import ghe_com_subdomain
        cases = {'octocorp.ghe.com': 'octocorp', 'Octo-Corp.GHE.com.': 'octo-corp', 'ghe.com': None,
                 'a.b.ghe.com': None, '-x.ghe.com': None, 'octo.ghe.com.evil.example': None, 'octo.github.com': None,
                 '': None, None: None}
        for host, expected in cases.items():
            with self.subTest(host=host):
                self.assertEqual(ghe_com_subdomain(host), expected)

    def test_www_github_com_is_an_alias_of_github_com(self):
        from services.integrations.providers import host_aliases
        self.assertEqual(host_aliases('github.com'), ('www.github.com',))
        self.assertEqual(host_aliases('gitlab.com'), ())

    def test_a_pat_and_an_installation_token_are_bearer_tokens(self):
        from services.integrations.http import credential_header
        self.assertEqual(credential_header('pat', 'x' * 10), ('Authorization', 'Bearer ' + 'x' * 10))
        self.assertEqual(credential_header('github_app', 'ghs_abc'), ('Authorization', 'Bearer ghs_abc'))

    def test_the_http_layer_refuses_a_private_key_as_its_credential(self):
        """D4's safety net: a PEM handed to IntegrationHttp by mistake is refused, and the refusal does not quote it."""
        from services.integrations.http import IntegrationHttp
        pem = app_key()[0]
        view = SimpleNamespace(provider='github', id=1, api_url='https://api.github.com', auth_kind='github_app',
                               ca_bundle_pem=None, legacy=False)
        with self.assertRaises(ValueError) as caught:
            IntegrationHttp(view, secret=pem)
        for line in pem_lines(pem):
            self.assertNotIn(line, str(caught.exception))


class PrivateKeyTest(unittest.TestCase):

    def test_a_github_key_is_read_with_its_fingerprint_and_size(self):
        import base64
        import hashlib
        from cryptography.hazmat.primitives import serialization
        from services.integrations import github_app
        pem, public = app_key()
        _key, info = github_app.load_private_key(pem)
        der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(info.bits, 2048)
        self.assertEqual(info.fingerprint, 'SHA256:' + base64.b64encode(hashlib.sha256(der).digest()).decode())
        self.assertEqual(github_app.key_info(pem), info)
        self.assertIsNone(github_app.key_info('not a key'))

    def test_the_refusals(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from services.integrations import github_app
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        encrypted = rsa_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.BestAvailableEncryption(b'pw-intg04')).decode()
        ec_pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        pem = app_key()[0]
        broken = pem.replace(pem_lines(pem)[3], 'A' * len(pem_lines(pem)[3]))
        cases = {
            'empty': ('  ', github_app.EMPTY),
            'encrypted': (encrypted, github_app.ENCRYPTED),
            'ec': (ec_pem, github_app.NOT_RSA),
            'broken': (broken, github_app.UNREADABLE),
            'certificate-like': ('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n',
                                 github_app.UNREADABLE),
            'too long': (pem + 'x' * (64 * 1024), github_app.TOO_LONG),
        }
        for label, (text, reason) in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(github_app.PrivateKeyError) as caught:
                    github_app.load_private_key(text)
                self.assertEqual(caught.exception.reason, reason)
                self.assertEqual(str(caught.exception), reason)
                self.assertIsNone(caught.exception.__cause__)

    def test_a_pasted_key_is_normalised(self):
        from services.integrations import github_app
        pem = app_key()[0]
        pasted = '\r\n  ' + pem.strip().replace('\n', '\r\n') + '\r\n\r\n'
        self.assertEqual(github_app.normalise_pem(pasted), pem)
        self.assertEqual(github_app.normalise_pem('   '), '')


class JwtTest(unittest.TestCase):

    NOW = 1_790_000_000

    def app(self, app_id=APP_ID):
        from services.integrations import github_app
        return github_app.GitHubApp(connection('https://api.github.com', app_id=app_id), app_key()[0],
                                    clock=lambda: self.NOW)

    def test_the_jwt_github_documents(self):
        import base64
        import json
        public = app_key()[1]
        token = self.app().jwt()
        header = json.loads(base64.urlsafe_b64decode(token.split('.')[0] + '=='))
        self.assertEqual(header['alg'], 'RS256')
        claims = verify_jwt(token, public, int(APP_ID), now=self.NOW)
        self.assertEqual((claims['iat'], claims['exp']), (self.NOW - 60, self.NOW + 540))
        self.assertLessEqual(claims['exp'] - claims['iat'], 600)
        self.assertIs(type(claims['iss']), int)

    def test_a_client_id_is_the_issuer_as_text(self):
        claims = verify_jwt(self.app(CLIENT_ID).jwt(), app_key()[1], CLIENT_ID, now=self.NOW)
        self.assertEqual(claims['iss'], CLIENT_ID)

    def test_a_jwt_signed_by_another_key_is_refused_by_the_server_side_check(self):
        other_public = app_key(label='other')[1]
        with self.assertRaisesRegex(ValueError, 'bad signature'):
            verify_jwt(self.app().jwt(), other_public, int(APP_ID), now=self.NOW)

    def test_neither_the_key_nor_the_jwt_is_in_a_repr(self):
        pem = app_key()[0]
        app = self.app()
        text = repr(app) + str(app) + repr(vars(app))
        self.assertIn(APP_ID, repr(app))
        self.assertIn(app.key_info.fingerprint, repr(app))
        for line in pem_lines(pem):
            self.assertNotIn(line, text)
        self.assertNotIn(app.jwt().split('.')[2], text)

    def test_the_two_narrowing_profiles(self):
        from services.integrations import github_app
        self.assertEqual(github_app.APPLICATION_PROFILE.body(),
                         {'permissions': {'contents': 'read', 'metadata': 'read', 'pull_requests': 'read'}})
        self.assertEqual(github_app.runner_profile('octo-corp/payments-api.git').body(),
                         {'permissions': {'contents': 'read'}, 'repositories': ['payments-api']})
        with self.assertRaises(ValueError):
            github_app.runner_profile('')


class InstallationTokenTest(_State):

    def setUp(self):
        super().setUp()
        _quiet_proxies(self)
        self.pem, public = app_key()
        self.server = FakeGitHubServer(public_key=public, issuer=int(APP_ID), installation_id=INSTALLATION_ID)
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)

    def provider(self, conn=None, pem=None):
        from services.integrations.scm.github import GitHubScmProvider
        return GitHubScmProvider(conn or connection(self.server.api_url), secret=pem or self.pem)

    def token_calls(self):
        return self.server.requests_to(f'/app/installations/{INSTALLATION_ID}/access_tokens')

    def test_a_token_is_minted_narrowed_and_then_reused(self):
        provider = self.provider()
        token = provider.installation_token()
        self.assertTrue(token.token.startswith('ghs_'))
        self.assertGreater(token.expires_at, datetime.now(timezone.utc) + timedelta(minutes=55))
        self.assertEqual(self.server.token_requests,
                         [{'permissions': {'contents': 'read', 'metadata': 'read', 'pull_requests': 'read'}}])
        self.assertEqual(len(self.server.jwt_claims), 1)
        self.assertNotIn(token.token, repr(token))
        # The second ask is answered from this process's cache: no request.
        self.assertEqual(self.provider().installation_token(), token)
        self.assertEqual(len(self.token_calls()), 1)

    def test_a_token_close_to_its_end_is_replaced(self):
        from services.integrations import github_app
        conn = connection(self.server.api_url)
        key = github_app.cache_key(conn, self.pem, github_app.APPLICATION_PROFILE)
        github_app.keep_token(key, github_app.InstallationToken(
            token='ghs_old', expires_at=datetime.now(timezone.utc) + timedelta(seconds=299)))
        token = self.provider(conn).installation_token()
        self.assertNotEqual(token.token, 'ghs_old')
        self.assertEqual(len(self.token_calls()), 1)
        github_app.keep_token(key, github_app.InstallationToken(
            token='ghs_fresh', expires_at=datetime.now(timezone.utc) + timedelta(seconds=301)))
        self.assertEqual(self.provider(conn).installation_token().token, 'ghs_fresh')
        self.assertEqual(len(self.token_calls()), 1)

    def test_a_new_key_or_a_new_save_never_reuses_the_old_token(self):
        first = self.provider().installation_token()
        other_pem = app_key(label='other')[0]
        self.server.public_key = app_key(label='other')[1]
        self.assertNotEqual(self.provider(pem=other_pem).installation_token(), first)
        later = connection(self.server.api_url, updated_at=datetime(2026, 10, 4, 10, 0))
        self.provider(later, pem=other_pem).installation_token()
        self.assertEqual(len(self.token_calls()), 3)

    def test_a_runner_token_is_one_repository_s_contents(self):
        from services.integrations import github_app
        self.provider().installation_token(github_app.runner_profile('octo-corp/payments-api'))
        self.assertEqual(self.server.token_requests,
                         [{'permissions': {'contents': 'read'}, 'repositories': ['payments-api']}])

    def test_the_application_client_carries_the_token_not_the_key(self):
        provider = self.provider()
        with provider.application_http() as http:
            response = http.get('/installation/repositories', params={'per_page': 1})
        self.assertEqual(response.status_code, 200)
        seen = self.server.requests_to('/installation/repositories')[-1]
        self.assertTrue(seen.headers['authorization'].startswith('Bearer ghs_'))

    def test_the_tokens_stay_in_this_process(self):
        """D5: the cache is a module dict; nothing in the module reaches the application's shared cache."""
        from pathlib import Path
        from services.integrations import github_app
        source = Path(github_app.__file__).read_text(encoding='utf-8')
        code = re.sub(r'""".*?"""', '', source, flags=re.DOTALL)
        found = re.search(r"config\[.CACHE.\]|config\.get\(.CACHE|current_app|redis|valkey", code, re.IGNORECASE)
        self.assertIsNone(found and found.group(0), 'github_app must not use a shared cache')
        self.assertIsInstance(github_app._TOKENS, dict)


class AppConnectionTestTest(_State):

    def setUp(self):
        super().setUp()
        _quiet_proxies(self)
        self.pem, self.public = app_key()

    def server(self, **kwargs):
        kwargs.setdefault('public_key', self.public)
        kwargs.setdefault('issuer', int(APP_ID))
        kwargs.setdefault('installation_id', INSTALLATION_ID)
        server = FakeGitHubServer(**kwargs)
        server.__enter__()
        self.addCleanup(server.__exit__, None, None, None)
        return server

    def run_test(self, server, **kwargs):
        from services.integrations.scm.github import GitHubScmProvider
        pem = kwargs.pop('pem', None) or self.pem
        return GitHubScmProvider(connection(server.api_url, **kwargs), secret=pem).test_connection()

    def test_the_three_steps(self):
        server = self.server()
        result = self.run_test(server)
        self.assertTrue(result.ok, result)
        steps = result.info['steps']
        self.assertEqual([(s['key'], s['ok'], s['status']) for s in steps],
                         [('app', True, 200), ('token', True, 201), ('repositories', True, 200)])
        self.assertEqual(steps[0]['request'], 'GET /app')
        self.assertEqual(steps[1]['request'], f'POST /app/installations/{INSTALLATION_ID}/access_tokens')
        self.assertEqual(steps[0]['app_name'], 'Sabotix (test)')
        self.assertEqual(steps[1]['permissions'], {'contents': 'read', 'metadata': 'read', 'pull_requests': 'read'})
        self.assertIn(steps[1]['expires_in_minutes'], (58, 59, 60))
        self.assertEqual((steps[2]['total_count'], steps[2]['repository_selection']), (3, 'selected'))
        self.assertEqual(result.info['rate_limit']['remaining'], 4997)
        self.assertTrue(steps[2]['request_id'].startswith('F4KE:'))
        # The JWT the server verified; GitHub's headers on every request; requests' own User-Agent; no Valkey.
        self.assertEqual(len(server.jwt_claims), 2)
        for seen in server.seen:
            self.assertEqual(seen.headers['accept'], 'application/vnd.github+json')
            self.assertEqual(seen.headers['x-github-api-version'], '2022-11-28')
            self.assertTrue(seen.headers['user-agent'].startswith('python-requests/'))
        self.assertEqual(server.seen[2].query, {'per_page': '1'})
        self.assertTrue(server.seen[2].headers['authorization'].startswith('Bearer ghs_'))

    def test_an_enterprise_server_is_reached_under_api_v3(self):
        server = self.server(mode='self_hosted')
        result = self.run_test(server, edition='self_hosted', web_url=server.url)
        self.assertTrue(result.ok, result)
        self.assertEqual([seen.path for seen in server.seen],
                         ['/api/v3/app', f'/api/v3/app/installations/{INSTALLATION_ID}/access_tokens',
                          '/api/v3/installation/repositories'])

    def test_an_enterprise_server_that_refuses_the_version_header_is_asked_without_it(self):
        server = self.server(mode='self_hosted')
        server.on('GET', '/api/v3/app', 400, {'message': 'unknown API version'})
        result = self.run_test(server, edition='self_hosted', web_url=server.url)
        self.assertTrue(result.ok, result)
        self.assertIs(result.info['api_version_header'], False)
        self.assertEqual(server.seen[0].headers.get('x-github-api-version'), '2022-11-28')
        self.assertNotIn('x-github-api-version', server.seen[1].headers)

    def test_a_key_github_does_not_know_is_auth(self):
        server = self.server(public_key=app_key(label='other')[1])
        result = self.run_test(server)
        self.assertFalse(result.ok)
        self.assertEqual((result.error_class, result.status), ('auth', 401))
        self.assertRegex(result.message, r"^GitHub rejected the App's JWT: .* \(reference [0-9a-f]{12}\)\.$")
        self.assertEqual(server.jwt_refusals, ['bad signature'])
        self.assertEqual([(s['key'], s['ok']) for s in result.info['steps']], [('app', False)])
        self.assertEqual(len(server.seen), 1)

    def test_an_installation_of_another_app_is_target_missing(self):
        server = self.server(installation_id=999)
        result = self.run_test(server)
        self.assertEqual((result.ok, result.error_class, result.status), (False, 'target_missing', 404))
        self.assertIn('The Installation ID does not belong to this App', result.message)
        self.assertEqual([(s['key'], s['ok']) for s in result.info['steps']], [('app', True), ('token', False)])

    def test_missing_app_fields_and_an_unreadable_key_send_nothing(self):
        server = self.server()
        for kwargs, expected in ((dict(app_id=''), 'App ID'), (dict(installation_id=None), 'Installation ID'),
                                 (dict(pem='-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n'),
                                  'not an unencrypted RSA private key')):
            with self.subTest(**{k: str(v)[:20] for k, v in kwargs.items()}):
                result = self.run_test(server, **kwargs)
                self.assertEqual((result.ok, result.error_class), (False, 'rejected'))
                self.assertIn(expected, result.message)
        self.assertEqual(server.seen, [])

    def test_github_s_answer_stays_in_the_log_without_the_key_or_the_jwt(self):
        """GitHub's 401 body is logged under the reference, with the key's lines, a JWT and a token masked: even an
        answer that quotes them leaves the log without them; the sentence carries none of it."""
        server = self.server()
        line = pem_lines(self.pem)[5]
        jwt_like = 'eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOjEyMzR9.c2lnbmF0dXJlLXZhbHVl'
        server.on('GET', '/app', 401, {'message': f'{SECRET_TEXT} {line} {jwt_like} ghs_ABCDEFGHIJKLMNOPQRSTUV'})
        with self.assertLogs('services.integrations.scm.github', level=logging.WARNING) as logs:
            result = self.run_test(server)
        log_text = '\n'.join(logs.output)
        reference = re.search(r'reference ([0-9a-f]{12})', result.message).group(1)
        self.assertIn(reference, log_text)
        self.assertIn(SECRET_TEXT, log_text)
        self.assertIn('X-GitHub-Request-Id', log_text)
        for secret in (line, jwt_like, 'ghs_ABCDEFGHIJKLMNOPQRSTUV'):
            self.assertNotIn(secret, log_text)
            self.assertNotIn(secret, result.message)
        self.assertNotIn(SECRET_TEXT, result.message)
        for pem_line in pem_lines(self.pem):
            self.assertNotIn(pem_line, repr(result))

    def test_a_secondary_rate_limit_cools_the_connection_down(self):
        server = self.server()
        server.on('GET', '/app', 403, {'message': 'You have exceeded a secondary rate limit.'},
                  headers={'Retry-After': '30'})
        result = self.run_test(server)
        self.assertEqual((result.error_class, result.status, result.info['retry_after']), ('rate_limited', 403, 30))
        again = self.run_test(server)
        self.assertEqual((again.ok, again.error_class), (False, 'rate_limited'))
        self.assertIn('no request is sent to it for', again.message)
        self.assertLessEqual(again.info['retry_after'], 30)
        self.assertEqual(len(server.seen), 1)

    def test_a_spent_primary_limit_waits_for_its_reset(self):
        import time
        server = self.server()
        server.on('GET', '/app', 403, {'message': 'API rate limit exceeded'},
                  headers={'X-RateLimit-Remaining': '0', 'X-RateLimit-Reset': str(int(time.time()) + 120)})
        result = self.run_test(server)
        self.assertEqual(result.error_class, 'rate_limited')
        self.assertTrue(115 <= result.info['retry_after'] <= 120, result.info)

    def test_a_secondary_limit_without_a_time_waits_a_minute(self):
        server = self.server()
        server.on('GET', '/app', 403, {'message': 'You have exceeded a secondary rate limit'})
        result = self.run_test(server)
        self.assertEqual((result.error_class, result.info['retry_after']), ('rate_limited', 60))

    def test_a_plain_403_is_forbidden_and_starts_no_cool_down(self):
        server = self.server()
        server.on('GET', '/app', 403, {'message': 'Resource not accessible by integration'})
        self.assertEqual(self.run_test(server).error_class, 'forbidden')
        self.assertTrue(self.run_test(server).ok)

    def test_a_redirect_is_not_followed(self):
        server = self.server()
        server.on('GET', '/app', 302, '', headers={'Location': 'https://elsewhere.example/app'})
        result = self.run_test(server)
        self.assertFalse(result.ok)
        self.assertEqual(result.status, 302)
        self.assertEqual(len(server.seen), 1)

    def test_the_pacing_spaces_requests(self):
        from services.integrations.scm import github
        waits = []
        pacer = github.Pacer('pace-test', clock=lambda: 100.0, sleep=waits.append)
        with patch('services.integrations.scm.github.MIN_INTERVAL_SECONDS', 0.1):
            pacer.wait_turn()
            pacer.wait_turn()
            pacer.wait_turn()
        self.assertEqual([round(w, 3) for w in waits], [0.1, 0.2])

    def test_the_reserve_rule(self):
        from services.integrations.scm.github import RATE_LIMIT_RESERVE, reserve_reached
        self.assertTrue(reserve_reached({'remaining': RATE_LIMIT_RESERVE - 1}))
        self.assertFalse(reserve_reached({'remaining': RATE_LIMIT_RESERVE}))
        self.assertFalse(reserve_reached({}))       # an Enterprise Server with rate limits off sends none


class TokenConnectionTestTest(_State):

    def setUp(self):
        super().setUp()
        _quiet_proxies(self)
        self.server = FakeGitHubServer(pats=(PAT, CLASSIC_PAT))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)

    def run_test(self, secret):
        from services.integrations.scm.github import GitHubScmProvider
        return GitHubScmProvider(connection(self.server.api_url, auth_kind='pat', app_id=None, installation_id=None),
                                 secret=secret).test_connection()

    def test_a_fine_grained_token(self):
        result = self.run_test(PAT)
        self.assertTrue(result.ok, result)
        self.assertEqual([(s['key'], s['ok']) for s in result.info['steps']],
                         [('user', True), ('user_repositories', True)])
        self.assertEqual(result.info['steps'][0]['login'], 'octo-bot')
        self.assertIs(result.info['classic_token'], False)
        self.assertEqual(self.server.seen[0].headers['authorization'], f'Bearer {PAT}')
        self.assertEqual(self.server.seen[1].query, {'per_page': '1'})

    def test_a_classic_token_works_and_is_flagged(self):
        result = self.run_test(CLASSIC_PAT)
        self.assertTrue(result.ok, result)
        self.assertIs(result.info['classic_token'], True)

    def test_a_rejected_token_is_auth_and_its_text_is_not_in_the_log(self):
        with self.assertLogs('services.integrations.scm.github', level=logging.WARNING) as logs:
            result = self.run_test(PAT[:-4] + 'XXXX')
        self.assertEqual((result.ok, result.error_class, result.status), (False, 'auth', 401))
        self.assertIn('GitHub rejected the token', result.message)
        self.assertNotIn(PAT[:-4], '\n'.join(logs.output))


if __name__ == '__main__':
    unittest.main()
