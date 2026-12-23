"""INTG-08 part A: Bitbucket's credentials and connection test (plan §3.1, §3.2, D1, D3, D19, D23, D24), against a
Bitbucket-shaped server on 127.0.0.1 that speaks Cloud (`/2.0`) and Data Center (`/rest/api/latest`).

- The provider row: Cloud and Data Center, the API address by edition (`https://api.bitbucket.org/2.0`, or
  `<address>/rest/api/latest`), three credential kinds, `x-token-auth` as the clone user, SCM only.
- All three kinds are `Authorization: Bearer <token>`; the fake server accepts nothing else (a Basic header, an app
  password, another token: 401).
- Cloud: the steps `user` (API token only: an access token cannot call `/2.0/user`), `workspace` (a project or
  repository token's 403 is a warning, not a failure) and `repositories`; the hourly rate-limit headers
  (`X-RateLimit-Limit/Resource/NearLimit`); a 401 says that app passwords stopped working on 2026-07-28; a 429 starts a
  cool-down during which no request is sent.
- Data Center: `application-properties` without a credential first, then the version rule (below 8.0 refused before the
  token is sent anywhere, below 9.0 a warning), then `projects` and `repos` with the token; a refused token, a sign-in
  redirect, a wrong context path.
- The token is in no log line, sentence, result or repr; parts C-D ask nothing (part B's discovery is in
  `test_intg_08_bitbucket_discovery.py`).
"""
import logging
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import requests

from tests.integrations.fake_bitbucket import FakeBitbucketServer

#: Made-up tokens in Bitbucket's shapes (an Atlassian API token, a Cloud access token, a Data Center token).
API_TOKEN = 'ATATT3xFfGF0INTG08AfakeApiToken0123456789abcdefghijklmnopqrstuvwxyz=A1B2C3D4'
WORKSPACE_TOKEN = 'ATCTT3xFfGF0INTG08AfakeWorkspaceToken0123456789abcdefghijklmn=E5F6A7B8'
PROJECT_TOKEN = 'ATCTT3xFfGF0INTG08AfakeProjectToken0123456789abcdefghijklmnop=C9D0E1F2'
REPOSITORY_TOKEN = 'ATCTT3xFfGF0INTG08AfakeRepositoryToken0123456789abcdefghijk=A3B4C5D6'
DC_TOKEN = 'BBDC-INTG08AfakeHttpAccessToken0123456789abcdefghijklmnopqrstuvwxyzAB'
APP_PASSWORD = 'ATBBINTG08AfakeAppPassword0123456789abcdefghijk'
TOKENS = {API_TOKEN: 'api', WORKSPACE_TOKEN: 'workspace', PROJECT_TOKEN: 'project', REPOSITORY_TOKEN: 'repository',
          DC_TOKEN: 'http'}
SECRETS = (API_TOKEN, WORKSPACE_TOKEN, PROJECT_TOKEN, REPOSITORY_TOKEN, DC_TOKEN, APP_PASSWORD)


def _quiet_proxies(test_case):
    """No proxy from the developer's shell: the server is on loopback."""
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


def cloud_connection(api_url, *, auth_kind='bitbucket_api_token', workspace='octo-corp', connection_id=801):
    return SimpleNamespace(provider='bitbucket', id=connection_id, key=str(connection_id), name='Bitbucket test',
                           edition='cloud', web_url=f'https://bitbucket.org/{workspace}', api_url=api_url,
                           effective_api_url=api_url, host='bitbucket.org', auth_kind=auth_kind, ca_bundle_pem=None,
                           legacy=False, username=None)


def dc_connection(web_url, *, api_url=None, connection_id=802):
    api_url = api_url or f'{web_url}/rest/api/latest'
    return SimpleNamespace(provider='bitbucket', id=connection_id, key=str(connection_id), name='Bitbucket DC test',
                           edition='self_hosted', web_url=web_url, api_url=api_url, effective_api_url=api_url,
                           host='127.0.0.1', auth_kind='bitbucket_http_token', ca_bundle_pem=None, legacy=False,
                           username=None)


class ProviderRowTest(unittest.TestCase):

    def test_bitbucket_row(self):
        from services.integrations.providers import provider
        spec = provider('bitbucket')
        self.assertEqual((spec.enabled, spec.editions, spec.auth_kinds, spec.cloud_web_url, spec.clone_username,
                          spec.capabilities, spec.tracker_class),
                         (True, ('cloud', 'self_hosted'),
                          ('bitbucket_api_token', 'bitbucket_access_token', 'bitbucket_http_token'), None,
                          'x-token-auth', frozenset({'scm'}), None))
        import importlib
        module, _, name = spec.scm_class.rpartition('.')
        self.assertTrue(hasattr(importlib.import_module(module), name))

    def test_the_api_address_follows_the_edition(self):
        from services.integrations.providers import api_url
        self.assertEqual(api_url('bitbucket', 'cloud', 'https://bitbucket.org/octo-corp'),
                         'https://api.bitbucket.org/2.0')
        self.assertEqual(api_url('bitbucket', 'self_hosted', 'https://git.corp.example/bitbucket/'),
                         'https://git.corp.example/bitbucket/rest/api/latest')
        self.assertEqual(api_url('bitbucket', 'self_hosted', 'https://bitbucket.corp.example'),
                         'https://bitbucket.corp.example/rest/api/latest')
        with self.assertRaises(ValueError):
            api_url('bitbucket', 'ghe_com', 'https://bitbucket.org/octo-corp')

    def test_the_workspace_of_a_cloud_address(self):
        from services.integrations.providers import bitbucket_workspace
        self.assertEqual(bitbucket_workspace('https://bitbucket.org/Octo-Corp/'), 'octo-corp')
        for address in ('https://bitbucket.org', 'https://bitbucket.org/a/b', 'https://example.org/octo',
                        'https://bitbucket.org/{6b1f0c2e-0000-4000-8000-000000000001}', 'not an address', None):
            with self.subTest(address=address):
                self.assertIsNone(bitbucket_workspace(address))

    def test_three_kinds_one_bearer_header(self):
        from services.integrations.http import IntegrationHttp, credential_header
        for kind, token in (('bitbucket_api_token', API_TOKEN), ('bitbucket_access_token', WORKSPACE_TOKEN),
                            ('bitbucket_http_token', DC_TOKEN)):
            with self.subTest(kind=kind):
                self.assertEqual(credential_header(kind, token), ('Authorization', f'Bearer {token}'))
                self.assertIsNone(credential_header(kind, ''))
                view = SimpleNamespace(provider='bitbucket', id=8, api_url='https://api.bitbucket.org/2.0',
                                       auth_kind=kind, ca_bundle_pem=None, legacy=False, username=None)
                http = IntegrationHttp(view, secret=token)
                self.assertNotIn(token, repr(http) + repr(vars(http)) + repr(http._session.auth))
                http.close()


class _Served(unittest.TestCase):

    def setUp(self):
        from services.integrations.scm import bitbucket
        bitbucket.reset_pacing()
        self.addCleanup(bitbucket.reset_pacing)
        pacing = patch.multiple('services.integrations.scm.bitbucket', CLOUD_MIN_INTERVAL_SECONDS=0,
                                DC_MIN_INTERVAL_SECONDS=0)
        pacing.start()
        self.addCleanup(pacing.stop)
        _quiet_proxies(self)

    def serve(self, **kwargs):
        kwargs.setdefault('tokens', TOKENS)
        fake = FakeBitbucketServer(**kwargs)
        fake.__enter__()
        self.addCleanup(fake.__exit__, None, None, None)
        return fake

    def provider(self, connection, token):
        from services.integrations import connections
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        http = connections.http_for(connection, secret=token)
        self.addCleanup(http.close)
        return BitbucketScmProvider(connection, http, secret=token)

    def run_test(self, connection, token):
        return self.provider(connection, token).test_connection()

    def assert_no_secret(self, text):
        for secret in SECRETS:
            self.assertNotIn(secret, text)


class CloudTest(_Served):

    def test_api_token_steps(self):
        fake = self.serve()
        with self.assertLogs('services.integrations', level=logging.DEBUG) as logs:
            result = self.run_test(cloud_connection(fake.cloud_api_url), API_TOKEN)
        self.assertTrue(result.ok, result)
        steps = result.info['steps']
        self.assertEqual([step['key'] for step in steps], ['user', 'workspace', 'repositories'])
        self.assertTrue(all(step['ok'] for step in steps))
        user, workspace, repositories = steps
        self.assertEqual((user['request'], user['login']), ('GET /2.0/user', 'Octo Bot'))
        self.assertEqual((workspace['request'], workspace['private']), ('GET /2.0/workspaces/octo-corp', True))
        self.assertEqual((repositories['request'], repositories['total_count']),
                         ('GET /2.0/repositories/octo-corp?pagelen=1', 7))
        self.assertEqual(result.info['hourly'], {'limit': 1000, 'resource': 'repository', 'near_limit': False})
        self.assertEqual(result.info['clone'], {'address': 'https://bitbucket.org/octo-corp/<repository>.git',
                                                'username': 'x-token-auth'})
        # INTG-14 part C3: the pull request probe of the first listed repository (the fake has none of its own: 404,
        # which leaves Dependency updates unconfirmed and the test OK).
        self.assertEqual([seen.path for seen in fake.seen],
                         ['/2.0/user', '/2.0/workspaces/octo-corp', '/2.0/repositories/octo-corp',
                          '/2.0/repositories/octo-corp/payments-api/pullrequests'])
        self.assertEqual(fake.seen[2].query, {'pagelen': '1'})
        self.assertEqual(fake.seen[-1].query, {'pagelen': '1'})
        for seen in fake.seen:
            self.assertEqual(seen.headers.get('authorization'), f'Bearer {API_TOKEN}')
            self.assertEqual(seen.headers.get('accept'), 'application/json')
        self.assert_no_secret('\n'.join(logs.output) + repr(result))

    def test_a_workspace_token_skips_the_user_step(self):
        fake = self.serve()
        result = self.run_test(cloud_connection(fake.cloud_api_url, auth_kind='bitbucket_access_token'),
                               WORKSPACE_TOKEN)
        self.assertTrue(result.ok, result)
        self.assertEqual([step['key'] for step in result.info['steps']], ['workspace', 'repositories'])
        self.assertNotIn('/2.0/user', [seen.path for seen in fake.seen])
        self.assertFalse(result.info.get('single_repository'))

    def test_a_project_or_repository_token_cannot_read_the_workspace_and_still_passes(self):
        fake = self.serve()
        for token, single in ((PROJECT_TOKEN, False), (REPOSITORY_TOKEN, True)):
            with self.subTest(token=TOKENS[token]):
                result = self.run_test(cloud_connection(fake.cloud_api_url, auth_kind='bitbucket_access_token'),
                                       token)
                self.assertTrue(result.ok, result)
                workspace, repositories = result.info['steps']
                self.assertEqual((workspace['key'], workspace['ok'], workspace['warning'], workspace['status']),
                                 ('workspace', True, True, 403))
                self.assertEqual(repositories['total_count'], 1 if single else 7)
                self.assertEqual(bool(result.info.get('single_repository')), single)

    def test_a_refused_token_names_the_end_of_app_passwords(self):
        fake = self.serve()
        for token in (APP_PASSWORD, 'not-a-token-the-server-knows-0123456789'):
            with self.subTest(token=token[:6]), self.assertLogs('services.integrations', level=logging.DEBUG) as logs:
                result = self.run_test(cloud_connection(fake.cloud_api_url), token)
                self.assertFalse(result.ok)
                self.assertEqual((result.error_class, result.status), ('auth', 401))
                self.assertIn('App passwords stopped working on 2026-07-28: create an API token or an access token',
                              result.message)
                self.assertIn('(reference ', result.message)
                self.assertNotIn('Unauthorized', result.message)        # Bitbucket's own text stays in the log
                self.assertEqual([step['ok'] for step in result.info['steps']], [False])
                self.assert_no_secret('\n'.join(logs.output) + repr(result))
        # Only a Bearer token gets in: the server refuses Basic (an app password with a user name) on its own.
        refused = requests.get(f'{fake.cloud_api_url}/user', auth=('octo-bot', API_TOKEN), timeout=5)
        self.assertEqual(refused.status_code, 401)

    def test_an_access_token_on_the_user_step_would_be_refused(self):
        fake = self.serve()
        result = self.run_test(cloud_connection(fake.cloud_api_url), WORKSPACE_TOKEN)
        self.assertEqual((result.ok, result.error_class), (False, 'auth'))

    def test_near_limit_is_reported_and_held(self):
        from services.integrations.scm import bitbucket
        fake = self.serve(near_limit=True)
        connection = cloud_connection(fake.cloud_api_url)
        provider = self.provider(connection, API_TOKEN)
        result = provider.test_connection()
        self.assertTrue(result.ok, result)
        self.assertTrue(result.info['hourly']['near_limit'])
        self.assertGreater(provider.near_limit_left(), bitbucket.NEAR_LIMIT_HOLD_SECONDS - 5)

    def test_a_429_cools_the_connection_down(self):
        fake = self.serve(throttle=1, retry_after=120)
        connection = cloud_connection(fake.cloud_api_url)
        result = self.run_test(connection, API_TOKEN)
        self.assertEqual((result.ok, result.error_class, result.info.get('retry_after')), (False, 'rate_limited', 120))
        sent = len(fake.seen)
        again = self.run_test(connection, API_TOKEN)
        self.assertEqual(again.error_class, 'rate_limited')
        self.assertEqual(len(fake.seen), sent, 'no request during the cool-down')

    def test_an_unknown_workspace_is_not_found(self):
        fake = self.serve()
        result = self.run_test(cloud_connection(fake.cloud_api_url, workspace='nobody-here'), API_TOKEN)
        self.assertEqual((result.ok, result.error_class, result.status), (False, 'not_found', 404))
        self.assertIn('nobody-here', result.message)
        self.assertNotIn("No workspace with identifier", result.message)

    def test_an_answer_that_is_not_the_api(self):
        fake = self.serve()
        fake.on('GET', '/2.0/user', 200, '<!DOCTYPE html><html><body>Log in</body></html>',
                headers={'Content-Type': 'text/html'})
        result = self.run_test(cloud_connection(fake.cloud_api_url), API_TOKEN)
        self.assertEqual((result.ok, result.error_class), (False, 'rejected'))
        self.assertIn('not with its API', result.message)
        fake.on('GET', '/2.0/user', 302, '', headers={'Location': 'https://id.atlassian.com/login'})
        sent = len(fake.seen)
        result = self.run_test(cloud_connection(fake.cloud_api_url), API_TOKEN)
        self.assertEqual((result.ok, result.error_class, result.status), (False, 'rejected', 302))
        self.assertEqual(len(fake.seen), sent + 1, 'the redirect is not followed')


class DataCenterTest(_Served):

    def test_the_version_is_read_without_the_token(self):
        fake = self.serve()
        with self.assertLogs('services.integrations', level=logging.DEBUG) as logs:
            result = self.run_test(dc_connection(fake.dc_web_url), DC_TOKEN)
        self.assertTrue(result.ok, result)
        version, projects, repositories = result.info['steps']
        self.assertEqual((version['key'], version['request'], version['version'], version['credential_sent']),
                         ('version', 'GET /rest/api/latest/application-properties', '9.6.3', False))
        self.assertFalse(version.get('warning'))
        self.assertEqual((projects['key'], projects['request'], projects['count'], projects['more']),
                         ('projects', 'GET /rest/api/latest/projects?limit=1', 1, True))
        self.assertEqual((repositories['key'], repositories['request'], repositories['count'], repositories['more']),
                         ('repositories', 'GET /rest/api/latest/repos?limit=1', 1, True))
        properties, *rest = fake.seen
        self.assertEqual(properties.path, '/bitbucket/rest/api/latest/application-properties')
        self.assertNotIn('authorization', properties.headers)
        self.assertEqual([seen.path for seen in rest],
                         ['/bitbucket/rest/api/latest/projects', '/bitbucket/rest/api/latest/repos'])
        for seen in rest:
            self.assertEqual(seen.headers.get('authorization'), f'Bearer {DC_TOKEN}')
            self.assertEqual(seen.query, {'limit': '1'})
        self.assertEqual(result.info['clone'], {'address': f'{fake.dc_web_url}/scm/<key>/<slug>.git',
                                                'username': 'x-token-auth'})
        self.assertNotIn('hourly', result.info)
        self.assert_no_secret('\n'.join(logs.output) + repr(result))

    def test_below_8_0_is_refused_before_the_token_goes_anywhere(self):
        for version in ('7.21.0', '5.16.10'):
            with self.subTest(version=version):
                fake = self.serve(version=version)
                result = self.run_test(dc_connection(fake.dc_web_url), DC_TOKEN)
                self.assertEqual((result.ok, result.error_class), (False, 'unsupported'))
                self.assertIn(f'Bitbucket Data Center {version} is older than 8.0', result.message)
                self.assertEqual([(step['key'], step['ok']) for step in result.info['steps']], [('version', False)])
                self.assertEqual(fake.authorised_requests(), [])

    def test_below_9_0_is_a_warning(self):
        fake = self.serve(version='8.19.4')
        result = self.run_test(dc_connection(fake.dc_web_url), DC_TOKEN)
        self.assertTrue(result.ok, result)
        self.assertTrue(result.info['version_warning'])
        self.assertTrue(result.info['steps'][0]['warning'])
        for version in ('9.0.0', '9.4.12', '10.5.0'):
            with self.subTest(version=version):
                fake = self.serve(version=version)
                result = self.run_test(dc_connection(fake.dc_web_url), DC_TOKEN)
                self.assertTrue(result.ok, result)
                self.assertFalse(result.info.get('version_warning'))

    def test_a_version_that_cannot_be_read_is_not_the_api(self):
        fake = self.serve(version='unknown')
        result = self.run_test(dc_connection(fake.dc_web_url), DC_TOKEN)
        self.assertEqual((result.ok, result.error_class), (False, 'rejected'))
        self.assertEqual(fake.authorised_requests(), [])

    def test_properties_behind_a_login_are_read_with_the_token(self):
        fake = self.serve(properties_need_auth=True)
        result = self.run_test(dc_connection(fake.dc_web_url), DC_TOKEN)
        self.assertTrue(result.ok, result)
        self.assertTrue(result.info['steps'][0]['credential_sent'])
        anonymous, with_token = fake.seen[:2]
        self.assertNotIn('authorization', anonymous.headers)
        self.assertEqual(with_token.headers.get('authorization'), f'Bearer {DC_TOKEN}')

    def test_a_refused_token(self):
        fake = self.serve()
        with self.assertLogs('services.integrations', level=logging.DEBUG) as logs:
            result = self.run_test(dc_connection(fake.dc_web_url), 'BBDC-not-the-token-0123456789abcdefghij')
        self.assertEqual((result.ok, result.error_class, result.status), (False, 'auth', 401))
        self.assertIn('Bitbucket Data Center rejected the token', result.message)
        self.assertNotIn('App passwords', result.message)
        self.assertNotIn('Authentication failed', result.message)
        self.assertEqual([(step['key'], step['ok']) for step in result.info['steps']],
                         [('version', True), ('projects', False)])
        self.assert_no_secret('\n'.join(logs.output) + repr(result))
        self.assertNotIn('BBDC-not-the-token-0123456789abcdefghij', '\n'.join(logs.output))

    def test_a_sign_in_redirect_is_auth(self):
        fake = self.serve()
        fake.on('GET', '/bitbucket/rest/api/latest/projects', 302, '',
                headers={'Location': f'{fake.dc_web_url}/login?next=/projects'})
        result = self.run_test(dc_connection(fake.dc_web_url), DC_TOKEN)
        self.assertEqual((result.ok, result.error_class), (False, 'auth'))
        self.assertIn('sign-in page', result.message)
        self.assertEqual(len(fake.requests_to('/bitbucket/rest/api/latest/projects')), 1)

    def test_a_wrong_context_path(self):
        fake = self.serve()
        result = self.run_test(dc_connection(f'{fake.url}/wrong'), DC_TOKEN)
        self.assertFalse(result.ok)
        self.assertIn(result.error_class, ('rejected', 'not_found'))
        self.assertIn('context path', result.message)
        self.assertEqual(fake.authorised_requests(), [])


class SecretsAndLaterPartsTest(_Served):

    def test_the_redactor_masks_bitbucket_tokens(self):
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        provider = BitbucketScmProvider(cloud_connection('https://api.bitbucket.org/2.0'), None, secret=API_TOKEN)
        text = provider._redact(f'a {API_TOKEN} b {DC_TOKEN} c {PROJECT_TOKEN} d {APP_PASSWORD} e')
        self.assert_no_secret(text)
        self.assertNotIn(API_TOKEN, repr(provider) + repr(vars(provider)))

    def test_later_parts_ask_the_repositorys_own_paths_only(self):
        """Refs, the tree and files (part C, `test_intg_08_bitbucket_scm.py`) and the dependency pull requests (part D,
        `test_intg_08_bitbucket_dependency_prs.py`) ask the repository's own paths only: here it is not there, so they
        are no."""
        fake = self.serve()
        provider = self.provider(cloud_connection(fake.cloud_api_url), API_TOKEN)
        with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING'):
            self.assertIsNone(provider.resolve_ref('octo-corp/payments-api', 'main'))
            self.assertEqual(provider.list_tree('octo-corp/payments-api', 'a' * 40), ([], True))
            self.assertIsNone(provider.get_file('octo-corp/payments-api', 'README.md', 'main'))
            self.assertEqual(provider.list_dependency_updates(['octo-corp/payments-api']), [])
        base = '/2.0/repositories/octo-corp/payments-api'
        self.assertEqual([seen.path for seen in fake.seen],
                         [f'{base}/refs/branches/main', f'{base}/refs/tags/main', f'{base}/src/{"a" * 40}/',
                          f'{base}/src/main/README.md', f'{base}/pullrequests'])

    def test_the_clone_credential_is_the_token(self):
        provider = self.provider(cloud_connection('https://api.bitbucket.org/2.0'), API_TOKEN)
        self.assertEqual(provider.clone_username(), 'x-token-auth')
        self.assertEqual(provider.clone_credential('octo-corp/payments-api'), API_TOKEN)
        self.assertIsNone(provider.last_clone_failure)


if __name__ == '__main__':
    unittest.main()
