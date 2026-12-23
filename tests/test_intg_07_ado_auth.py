"""INTG-07 part A1: Azure DevOps' credentials (plan §3.1, §3.2, D4, D5, D22, D24), against an Azure DevOps-shaped
server on 127.0.0.1 with Microsoft Entra's token endpoint.

- The provider row: Services and Server, Entra service principal (client secret, certificate) and PAT, `pat` as the
  clone user, SCM and Issues; `api_url` is the web address; `{org}.visualstudio.com` is an alias of the Services
  connection of `{org}` only; `HEADER_ONLY_AUTH_KINDS` names the kinds whose secret never goes into IntegrationHttp.
- A PAT is `Authorization: Basic base64(":" + PAT)` (empty user name); the 84-character `AZDO` shape only warns.
- Entra with a client secret: the token request's form (`client_credentials`, the Azure DevOps scope), a token longer
  than 512 characters, kept in this process and reused until 5 minutes before it expires, minted again for a new
  secret; AADSTS answers sorted into the error classes.
- Entra with a certificate: the client assertion (RS256, `x5t`, `aud` the token endpoint, `iss`/`sub` the client id,
  `exp - nbf <= 600`) really verified by the fake server; the PEM refusals (key and certificate do not match, password,
  expired, over 64 KiB, missing parts) name a reason, never a part of the PEM.
- The secret, the certificate's key and the token are in no log line, sentence or repr.
"""
import base64
import logging
import os
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

from tests.integrations.fake_azure_devops import (ENTRA_SCOPE, FakeAzureDevOpsServer, basic_value, entra_certificate,
                                                  x5t_of)

TENANT_ID = '72f988bf-86f1-41af-91ab-2d7cd011db47'
CLIENT_ID = '6731de76-14a6-49ae-97bc-6eba6914391e'
CLIENT_SECRET = 'Qx08Q~INTG07A1fakeSecretValue.abcdefghijklmnop'
#: 84 characters with the `AZDO` signature at positions 76-80 (plan [A15]); made up.
PAT = 'INTG07A1fakePersonalAccessToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHI' + 'AZDO' + 'q7Zt'
SECRET_TEXT = 'INTG07A1-PROVIDER-BODY-TEXT'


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


def connection(web_url, *, auth_kind='entra_secret', edition='cloud', tenant_id=TENANT_ID, app_id=CLIENT_ID,
               api_version=None, connection_id=701, updated_at=None):
    return SimpleNamespace(provider='azure_devops', id=connection_id, key=str(connection_id), name='ADO test',
                           edition=edition, web_url=web_url, api_url=None, effective_api_url=web_url,
                           host='dev.azure.com', auth_kind=auth_kind, tenant_id=tenant_id, app_id=app_id,
                           api_version=api_version, ca_bundle_pem=None, legacy=False,
                           updated_at=updated_at or datetime(2026, 10, 4, 9, 0))


class _State(unittest.TestCase):
    """Every test starts with no cached token and leaves none behind; the Entra authority is the fake server."""

    def setUp(self):
        from services.integrations import azure_devops_auth
        azure_devops_auth.forget_tokens()
        self.addCleanup(azure_devops_auth.forget_tokens)
        _quiet_proxies(self)

    def serve(self, **kwargs):
        kwargs.setdefault('tenant_id', TENANT_ID)
        kwargs.setdefault('client_id', CLIENT_ID)
        fake = FakeAzureDevOpsServer(**kwargs)
        fake.__enter__()
        self.addCleanup(fake.__exit__, None, None, None)
        patcher = patch('services.integrations.azure_devops_auth.ENTRA_AUTHORITY', fake.url)
        patcher.start()
        self.addCleanup(patcher.stop)
        return fake


class ProviderRowTest(unittest.TestCase):

    def test_azure_devops_row(self):
        from services.integrations.providers import provider
        spec = provider('azure_devops')
        self.assertEqual((spec.enabled, spec.editions, spec.auth_kinds, spec.cloud_web_url, spec.clone_username,
                          spec.capabilities),
                         (True, ('cloud', 'self_hosted'), ('entra_secret', 'entra_certificate', 'basic_pat'), None,
                          'pat', frozenset({'scm', 'issues'})))
        import importlib
        module, _, name = spec.scm_class.rpartition('.')
        self.assertTrue(hasattr(importlib.import_module(module), name))

    def test_the_api_address_is_the_web_address(self):
        from services.integrations.providers import api_url
        self.assertEqual(api_url('azure_devops', 'cloud', 'https://dev.azure.com/fabrikam/'),
                         'https://dev.azure.com/fabrikam')
        self.assertEqual(api_url('azure_devops', 'self_hosted', 'https://tfs.corp.example/tfs/DefaultCollection'),
                         'https://tfs.corp.example/tfs/DefaultCollection')

    def test_header_only_kinds(self):
        from services.integrations import providers
        self.assertEqual(providers.HEADER_ONLY_AUTH_KINDS,
                         frozenset({'github_app', 'entra_secret', 'entra_certificate'}))
        self.assertNotIn(providers.AUTH_BASIC_PAT, providers.HEADER_ONLY_AUTH_KINDS)

    def test_the_visualstudio_alias_belongs_to_one_organization(self):
        from services.integrations.providers import host_aliases_for
        services = connection('https://dev.azure.com/Fabrikam')
        server = connection('https://tfs.corp.example/tfs/DefaultCollection', edition='self_hosted')
        server.host = 'tfs.corp.example'
        github = SimpleNamespace(provider='github', edition='cloud', host='github.com', web_url='https://github.com')
        self.assertEqual(host_aliases_for(services), ('fabrikam.visualstudio.com',))
        self.assertEqual(host_aliases_for(server), ())
        self.assertEqual(host_aliases_for(github), ('www.github.com',))

    def test_a_pat_is_basic_with_an_empty_user_name(self):
        from services.integrations.http import credential_header
        expected = 'Basic ' + base64.b64encode(f':{PAT}'.encode()).decode()
        self.assertEqual(credential_header('basic_pat', PAT), ('Authorization', expected))
        self.assertEqual(basic_value(PAT), expected)
        self.assertIsNone(credential_header('basic_pat', ''))

    def test_the_http_layer_takes_basic_pat_and_masks_both_forms(self):
        from services.integrations.http import IntegrationHttp
        view = SimpleNamespace(provider='azure_devops', id=7, api_url='https://dev.azure.com/fabrikam',
                               auth_kind='basic_pat', ca_bundle_pem=None, legacy=False)
        http = IntegrationHttp(view, secret=PAT)
        encoded = base64.b64encode(f':{PAT}'.encode()).decode()
        text = f'{PAT} and {encoded}'
        self.assertNotIn(PAT, http._redact(text))
        self.assertNotIn(encoded, http._redact(text))
        for shown in (repr(http), repr(http._session.auth), str(vars(http))):
            self.assertNotIn(PAT, shown)
            self.assertNotIn(encoded, shown)
        http.close()

    def test_an_entra_kind_is_not_an_http_credential(self):
        """D4: a client secret or a certificate never becomes IntegrationHttp's credential."""
        from services.integrations.http import IntegrationHttp
        for kind in ('entra_secret', 'entra_certificate'):
            view = SimpleNamespace(provider='azure_devops', id=7, api_url='https://dev.azure.com/fabrikam',
                                   auth_kind=kind, ca_bundle_pem=None, legacy=False)
            with self.subTest(kind=kind), self.assertRaises(ValueError) as caught:
                IntegrationHttp(view, secret=CLIENT_SECRET)
            self.assertNotIn(CLIENT_SECRET, str(caught.exception))

    def test_the_pat_shape_only_warns(self):
        from services.integrations import azure_devops_auth as auth
        self.assertEqual(len(PAT), 84)
        self.assertEqual(PAT[76:80], 'AZDO')
        self.assertIsNone(auth.pat_warning(PAT))
        self.assertEqual(auth.pat_warning(PAT[:52]), auth.PAT_SHAPE_UNUSUAL)
        self.assertEqual(auth.pat_warning(PAT[:76] + 'XXXX' + PAT[80:]), auth.PAT_SHAPE_UNUSUAL)

    def test_api_version_and_base_path(self):
        from services.integrations import azure_devops_auth as auth
        services = connection('https://dev.azure.com/fabrikam')
        self.assertEqual(auth.api_version_of(services), '7.1')
        server = connection('https://tfs.corp.example/tfs/DefaultCollection', edition='self_hosted',
                            api_version='6.0')
        self.assertEqual(auth.api_version_of(server), '6.0')
        server.api_version = None
        self.assertEqual(auth.api_version_of(server), '7.1')
        self.assertEqual(auth.base_path(services), '/_apis')
        self.assertEqual(auth.base_path(services, 'Web Portal'), '/Web%20Portal/_apis')
        self.assertEqual(auth.base_path(services, 'a/b'), '/a%2Fb/_apis')
        self.assertEqual([version for version, _label in auth.SERVER_API_VERSIONS], ['7.1', '7.0', '6.0'])


class EntraSecretTest(_State):

    def test_the_token_request(self):
        from services.integrations import azure_devops_auth as auth
        fake = self.serve(client_secret=CLIENT_SECRET)
        conn = connection(fake.web_url)
        token = auth.access_token(conn, CLIENT_SECRET)
        self.assertGreater(len(token.token), 512)       # D4: it would not fit IntegrationHttp.secret
        self.assertEqual(token.expires_in, 3599)
        [request] = fake.requests_to(fake.token_path)
        self.assertEqual(request.method, 'POST')
        self.assertEqual(request.headers.get('content-type'), 'application/x-www-form-urlencoded')
        self.assertNotIn('authorization', request.headers)
        self.assertEqual(fake.token_requests, [{'grant_type': 'client_credentials', 'client_id': CLIENT_ID,
                                                'client_secret': CLIENT_SECRET, 'scope': ENTRA_SCOPE}])
        self.assertEqual(auth.ENTRA_SCOPE, '499b84ac-1321-427f-aa17-267ca6975798/.default')
        self.assertEqual(auth.headers_for(conn, CLIENT_SECRET), {'Authorization': f'Bearer {token.token}'})
        self.assertEqual(fake.token_requests_made(), 1)     # headers_for took the cached token

    def test_the_cache_refreshes_five_minutes_before_expiry(self):
        from services.integrations import azure_devops_auth as auth
        fake = self.serve(client_secret=CLIENT_SECRET)
        conn = connection(fake.web_url)
        now = [1_900_000_000]
        first = auth.access_token(conn, CLIENT_SECRET, clock=lambda: now[0])
        now[0] += 3599 - 301
        self.assertEqual(auth.access_token(conn, CLIENT_SECRET, clock=lambda: now[0]).token, first.token)
        self.assertEqual(fake.token_requests_made(), 1)
        now[0] += 2
        second = auth.access_token(conn, CLIENT_SECRET, clock=lambda: now[0])
        self.assertNotEqual(second.token, first.token)
        self.assertEqual(fake.token_requests_made(), 2)

    def test_a_new_secret_or_a_new_save_is_a_new_token(self):
        from services.integrations import azure_devops_auth as auth
        fake = self.serve(client_secret=CLIENT_SECRET)
        conn = connection(fake.web_url)
        auth.access_token(conn, CLIENT_SECRET)
        conn.updated_at = datetime(2026, 10, 4, 10, 0)
        auth.access_token(conn, CLIENT_SECRET)
        self.assertEqual(fake.token_requests_made(), 2)
        auth.forget_tokens(conn.id)
        auth.access_token(conn, CLIENT_SECRET)
        self.assertEqual(fake.token_requests_made(), 3)

    def test_nothing_secret_in_logs_or_reprs(self):
        from services.integrations import azure_devops_auth as auth
        fake = self.serve(client_secret=CLIENT_SECRET)
        conn = connection(fake.web_url)
        with self.assertLogs('services.integrations', level=logging.DEBUG) as logs:
            logging.getLogger('services.integrations').debug('marker')
            token = auth.access_token(conn, CLIENT_SECRET)
            with self.assertRaises(auth.EntraTokenError):
                auth.access_token(conn, 'wrong-' + CLIENT_SECRET)
        text = '\n'.join(logs.output)
        for secret in (CLIENT_SECRET, token.token, token.token[:60]):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret, repr(token))
        self.assertIn('7000215', text)                      # the AADSTS code goes to the log, by its reference
        self.assertNotIn('Invalid client secret provided', text)

    def test_aadsts_answers_and_their_classes(self):
        from services.integrations import azure_devops_auth as auth
        fake = self.serve(client_secret=CLIENT_SECRET)
        cases = (
            (connection(fake.web_url), 'wrong-secret', 'auth', 'rejected the client secret'),
            (connection(fake.web_url, app_id='00000000-0000-0000-0000-000000000001'), CLIENT_SECRET, 'rejected',
             'no such application'),
            (connection(fake.web_url, tenant_id='nobody.onmicrosoft.com'), CLIENT_SECRET, 'rejected',
             'no such directory'),
        )
        for conn, secret, error_class, sentence in cases:
            with self.subTest(error_class=error_class, sentence=sentence):
                with self.assertRaises(auth.EntraTokenError) as caught:
                    auth.access_token(conn, secret)
                failure = caught.exception.failure
                self.assertEqual(failure.error_class, error_class)
                self.assertIn(sentence, str(failure))
                self.assertIn('reference', str(failure))
                self.assertNotIn(secret, str(failure))

    def test_rate_limited_and_transient(self):
        from services.integrations import azure_devops_auth as auth
        fake = self.serve(client_secret=CLIENT_SECRET)
        conn = connection(fake.web_url)
        # A Retry-After over the client's retry budget (10 s) is not waited for: one answer. Without one the client
        # retries a POST's 429 (RETRIES: three answers), never its 5xx.
        fake.on('POST', fake.token_path, 429, {'error': 'temporarily_unavailable', 'error_codes': [50196]},
                headers={'Retry-After': '30'}, times=1)
        with patch('services.integrations.http.time.sleep'), self.assertRaises(auth.EntraTokenError) as caught:
            auth.access_token(conn, CLIENT_SECRET)
        self.assertEqual((caught.exception.failure.error_class, caught.exception.failure.retry_after),
                         ('rate_limited', 30))
        # sec-082b I6: a failed token request holds the next one; each case below starts without that hold.
        auth.forget_tokens()
        fake.on('POST', fake.token_path, 429, {'error': 'temporarily_unavailable'}, times=3)
        with patch('services.integrations.http.time.sleep'), self.assertRaises(auth.EntraTokenError) as caught:
            auth.access_token(conn, CLIENT_SECRET)
        self.assertEqual((caught.exception.failure.error_class, caught.exception.failure.retry_after),
                         ('rate_limited', auth.ENTRA_TOKEN_RETRY_AFTER_DEFAULT))
        auth.forget_tokens()
        fake.on('POST', fake.token_path, 503, f'<html>{SECRET_TEXT}</html>', headers={'Content-Type': 'text/html'})
        with self.assertRaises(auth.EntraTokenError) as caught:
            auth.access_token(conn, CLIENT_SECRET)
        self.assertEqual(caught.exception.failure.error_class, 'transient')
        self.assertNotIn(SECRET_TEXT, str(caught.exception.failure))

    def test_an_answer_without_a_token_is_refused(self):
        from services.integrations import azure_devops_auth as auth
        fake = self.serve(client_secret=CLIENT_SECRET)
        fake.on('POST', fake.token_path, 200, {'token_type': 'Bearer', 'expires_in': 3599})
        with self.assertRaises(auth.EntraTokenError) as caught:
            auth.access_token(connection(fake.web_url), CLIENT_SECRET)
        self.assertEqual(caught.exception.failure.error_class, 'rejected')

    def test_tenant_and_client_id_are_needed(self):
        from services.integrations import azure_devops_auth as auth
        for conn in (connection('https://dev.azure.com/fabrikam', tenant_id=None),
                     connection('https://dev.azure.com/fabrikam', app_id='')):
            with self.subTest(conn=conn), self.assertRaises(auth.EntraTokenError) as caught:
                auth.access_token(conn, CLIENT_SECRET)
            self.assertEqual(caught.exception.failure.error_class, 'rejected')
        with self.assertRaises(auth.EntraTokenError) as caught:
            auth.access_token(connection('https://dev.azure.com/fabrikam'), '')
        self.assertEqual(caught.exception.failure.error_class, 'not_configured')


class EntraCertificateTest(_State):

    def test_the_client_assertion_is_verified_by_the_server(self):
        from services.integrations import azure_devops_auth as auth
        pem, certificate = entra_certificate()
        fake = self.serve(certificate=certificate)
        conn = connection(fake.web_url, auth_kind='entra_certificate')
        token = auth.access_token(conn, pem)
        self.assertGreater(len(token.token), 512)
        self.assertEqual(fake.assertion_refusals, [])
        [form] = fake.token_requests
        self.assertEqual(form['client_assertion_type'], 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer')
        self.assertNotIn('client_secret', form)
        [header] = fake.assertion_headers
        [claims] = fake.assertion_claims
        self.assertEqual((header['alg'], header['typ'], header['x5t']), ('RS256', 'JWT', x5t_of(certificate)))
        self.assertEqual((claims['aud'], claims['iss'], claims['sub']), (fake.token_url, CLIENT_ID, CLIENT_ID))
        self.assertLessEqual(claims['exp'] - claims['nbf'], 600)
        self.assertEqual(claims['exp'] - claims['nbf'], auth.JWT_LIFETIME_SECONDS + auth.JWT_BACKDATE_SECONDS)
        # The key never goes over the wire, only the signed assertion.
        body = fake.requests_to(fake.token_path)[0].body.decode()
        for line in pem_lines(pem):
            self.assertNotIn(line, body)

    def test_a_certificate_entra_does_not_know_is_refused(self):
        from services.integrations import azure_devops_auth as auth
        pem, _certificate = entra_certificate('other')
        _registered_pem, registered = entra_certificate()
        fake = self.serve(certificate=registered)
        with self.assertRaises(auth.EntraTokenError) as caught:
            auth.access_token(connection(fake.web_url, auth_kind='entra_certificate'), pem)
        self.assertEqual(caught.exception.failure.error_class, 'auth')
        self.assertIn('certificate', str(caught.exception.failure))
        self.assertEqual(fake.assertion_refusals, ['x5t is not the certificate thumbprint'])

    def test_the_certificate_s_page_facts(self):
        import hashlib
        from cryptography.hazmat.primitives import serialization
        from services.integrations import azure_devops_auth as auth
        pem, certificate = entra_certificate()
        info = auth.certificate_info(pem)
        der = certificate.public_bytes(serialization.Encoding.DER)
        self.assertEqual(info.thumbprint, hashlib.sha1(der).hexdigest().upper())  # noqa: S324 -- Entra's display
        self.assertEqual(info.x5t, x5t_of(certificate))
        self.assertEqual(info.not_after, certificate.not_valid_after_utc)
        self.assertEqual(info.bits, 2048)
        for shown in (repr(info), repr(auth.load_certificate(pem))):
            for line in pem_lines(pem):
                self.assertNotIn(line, shown)
        self.assertIsNone(auth.certificate_info('not a pem'))

    def test_pem_refusals(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from services.integrations import azure_devops_auth as auth
        pem, _certificate = entra_certificate()
        other_pem, _other = entra_certificate('other')
        key_part = pem[:pem.index('-----BEGIN CERTIFICATE-----')]
        cert_part = pem[pem.index('-----BEGIN CERTIFICATE-----'):]
        other_cert = other_pem[other_pem.index('-----BEGIN CERTIFICATE-----'):]
        expired_pem, _expired = entra_certificate('expired', expired=True)
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        encrypted_key = load_pem_private_key(key_part.encode(), password=None).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b'intg07-password')).decode()
        ec_key = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        cases = {
            'mismatch': key_part + other_cert,
            'encrypted': encrypted_key + cert_part,
            'expired': expired_pem,
            'too_long': pem + '#' * (64 * 1024),
            'no_certificate': key_part,
            'no_key': cert_part,
            'not_rsa': ec_key + cert_part,
            'unreadable': '-----BEGIN PRIVATE KEY-----\nnot base64\n-----END PRIVATE KEY-----\n' + cert_part,
            'empty': '   ',
        }
        for reason, text in cases.items():
            with self.subTest(reason=reason):
                with self.assertRaises(auth.CertificateError) as caught:
                    auth.load_certificate(text)
                self.assertEqual(caught.exception.reason, reason)
                self.assertEqual(str(caught.exception), reason)
        # Certificate first, key second is the same credential.
        self.assertEqual(auth.load_certificate(cert_part + key_part).info.thumbprint,
                         auth.load_certificate(pem).info.thumbprint)

    def test_an_assertion_is_short_lived_and_names_the_endpoint(self):
        from services.integrations import azure_devops_auth as auth
        from tests.integrations.fake_azure_devops import verify_assertion
        pem, certificate = entra_certificate()
        conn = connection('https://dev.azure.com/fabrikam', auth_kind='entra_certificate')
        now = 1_900_000_000
        assertion = auth.client_assertion(conn, pem, clock=lambda: now)
        header, claims = verify_assertion(assertion, certificate, CLIENT_ID, auth.token_url(TENANT_ID), now=now)
        self.assertEqual(auth.token_url(TENANT_ID),
                         f'https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token')
        self.assertEqual((claims['nbf'], claims['exp']), (now - 60, now + 540))
        self.assertTrue(claims['jti'])
        self.assertNotEqual(claims['jti'], verify_assertion(auth.client_assertion(conn, pem, clock=lambda: now),
                                                            certificate, CLIENT_ID, auth.token_url(TENANT_ID),
                                                            now=now)[1]['jti'])

    def test_the_tokens_are_kept_in_process_only(self):
        """D5: the cache is this module's dict, keyed without the PEM; the token outlives the call in it only."""
        from services.integrations import azure_devops_auth as auth
        pem, certificate = entra_certificate()
        fake = self.serve(certificate=certificate)
        conn = connection(fake.web_url, auth_kind='entra_certificate')
        auth.access_token(conn, pem)
        auth.access_token(conn, pem)
        self.assertEqual(fake.token_requests_made(), 1)
        self.assertEqual(len(auth._TOKENS), 1)
        key = next(iter(auth._TOKENS))
        for line in pem_lines(pem):
            self.assertNotIn(line, repr(key))
        self.assertLess(datetime.now(timezone.utc), auth._TOKENS[key].expires_at)


if __name__ == '__main__':
    unittest.main()
