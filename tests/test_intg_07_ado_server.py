"""INTG-07 part A1: Azure DevOps repository addresses (plan §3.3) and Azure DevOps Server, against an Azure
DevOps-shaped server on 127.0.0.1.

- `repository_path(connection, path, host)` turns a repository path into (project, repository) for the
  connection's own organization or collection only: Services `{org}/{project}/_git/{repo}` and
  `{org}/_git/{repo}` (project named after the repository), the legacy `{org}.visualstudio.com` host with or without
  `DefaultCollection`, Server `tfs/{collection}/{project}/_git/{repo}` and `{collection}/{project}/_git/{repo}`;
  another organization's or collection's path, a path without `_git`, and anything after the repository name are
  not asked. Percent-encoded names are decoded.
- `clone_url` is built from the connection's own address, the names percent-encoded.
- A Server connection's test sends its own `api-version` and goes over TLS against the connection's CA bundle; a PAT
  is Basic with an empty user name; an `api-version` the server does not know is `unsupported`; a Windows-only server
  is `unsupported`; the Services shape without a credential is a sign-in page (`auth`).
"""
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tests.integrations.fake_azure_devops import FakeAzureDevOpsServer, basic_value

PAT = 'INTG07A1srvrPersonalAccessToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHI' + 'AZDO' + 'q7Zt'


def _quiet_proxies(test_case, ca_file=None):
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


def connection(web_url, *, edition='cloud', host=None, api_version=None, auth_kind='basic_pat', ca_bundle_pem=None,
               connection_id=702):
    from urllib.parse import urlsplit
    return SimpleNamespace(provider='azure_devops', id=connection_id, key=str(connection_id), name='ADO',
                           edition=edition, web_url=web_url, api_url=None, effective_api_url=web_url,
                           host=host or urlsplit(web_url).hostname, auth_kind=auth_kind, tenant_id=None, app_id=None,
                           api_version=api_version, ca_bundle_pem=ca_bundle_pem, legacy=False, enabled=True,
                           scm_enabled=True, issues_enabled=False, updated_at=None)


SERVICES = connection('https://dev.azure.com/fabrikam')
SERVER_TFS = connection('https://tfs.corp.example/tfs/DefaultCollection', edition='self_hosted', api_version='7.0')
SERVER_ROOT = connection('https://ado.corp.example:8443/DefaultCollection', edition='self_hosted', api_version='7.1')


class AddressShapeTest(unittest.TestCase):
    """Plan §3.3's table."""

    def test_the_address_shapes(self):
        from services.integrations.scm.azure_devops import repository_path
        cases = (
            # Services
            (SERVICES, 'dev.azure.com', 'fabrikam/Payments/_git/payments-api', ('Payments', 'payments-api')),
            (SERVICES, 'dev.azure.com', 'Fabrikam/Payments/_git/payments-api', ('Payments', 'payments-api')),
            (SERVICES, 'dev.azure.com', 'fabrikam/_git/Payments', ('Payments', 'Payments')),
            (SERVICES, 'dev.azure.com', 'fabrikam/Web%20Portal/_git/Web.Portal', ('Web Portal', 'Web.Portal')),
            (SERVICES, 'dev.azure.com', 'contoso/Payments/_git/payments-api', None),
            (SERVICES, 'dev.azure.com', 'fabrikam/Payments', None),
            (SERVICES, 'dev.azure.com', 'fabrikam/Payments/_git', None),
            (SERVICES, 'dev.azure.com', 'fabrikam/Payments/_git/payments-api/pullrequests', None),
            (SERVICES, 'dev.azure.com', 'fabrikam/a/b/_git/c', None),
            # The legacy host of the same organization
            (SERVICES, 'fabrikam.visualstudio.com', 'Payments/_git/payments-api', ('Payments', 'payments-api')),
            (SERVICES, 'fabrikam.visualstudio.com', 'DefaultCollection/Payments/_git/payments-api',
             ('Payments', 'payments-api')),
            (SERVICES, 'fabrikam.visualstudio.com', '_git/Payments', ('Payments', 'Payments')),
            (SERVICES, 'contoso.visualstudio.com', 'Payments/_git/payments-api', None),
            (SERVICES, 'other.example', 'fabrikam/Payments/_git/payments-api', None),
            # Server, with and without a virtual directory
            (SERVER_TFS, 'tfs.corp.example', 'tfs/DefaultCollection/Payments/_git/payments-api',
             ('Payments', 'payments-api')),
            (SERVER_TFS, 'tfs.corp.example', 'tfs/defaultcollection/Payments/_git/payments-api',
             ('Payments', 'payments-api')),
            (SERVER_TFS, 'tfs.corp.example', 'tfs/DefaultCollection/_git/Payments', ('Payments', 'Payments')),
            (SERVER_TFS, 'tfs.corp.example', 'tfs/OtherCollection/Payments/_git/payments-api', None),
            (SERVER_TFS, 'tfs.corp.example', 'DefaultCollection/Payments/_git/payments-api', None),
            (SERVER_ROOT, 'ado.corp.example', 'DefaultCollection/Payments/_git/payments-api',
             ('Payments', 'payments-api')),
            (SERVER_ROOT, 'ado.corp.example', 'tfs/DefaultCollection/Payments/_git/payments-api', None),
        )
        for conn, host, path, expected in cases:
            with self.subTest(web_url=conn.web_url, host=host, path=path):
                self.assertEqual(repository_path(conn, path, host), expected)

    def test_a_dot_git_suffix_is_read_off_with_the_address(self):
        from services.integrations.scm.azure_devops import repository_path
        from services.integrations.urls import repository_ref
        ref = repository_ref('https://dev.azure.com/fabrikam/Payments/_git/payments-api.git')
        self.assertEqual(repository_path(SERVICES, ref.path, ref.host), ('Payments', 'payments-api'))
        ref = repository_ref('https://tfs.corp.example/tfs/DefaultCollection/Payments/_git/payments-api/')
        self.assertEqual(repository_path(SERVER_TFS, ref.path, ref.host), ('Payments', 'payments-api'))

    def test_clone_url(self):
        from services.integrations.scm.azure_devops import AzureDevOpsScmProvider
        cases = (
            (SERVICES, 'fabrikam/Payments/_git/payments-api', 'https://dev.azure.com/fabrikam/Payments/_git/payments-api'),
            (SERVICES, 'fabrikam/Web%20Portal/_git/Web.Portal',
             'https://dev.azure.com/fabrikam/Web%20Portal/_git/Web.Portal'),
            (SERVICES, 'Payments/_git/payments-api', 'https://dev.azure.com/fabrikam/Payments/_git/payments-api'),
            (SERVER_TFS, 'tfs/DefaultCollection/Payments/_git/payments-api',
             'https://tfs.corp.example/tfs/DefaultCollection/Payments/_git/payments-api'),
        )
        for conn, path, expected in cases:
            with self.subTest(path=path):
                self.assertEqual(AzureDevOpsScmProvider(conn, secret=PAT).clone_url(path), expected)
        with self.assertRaises(ValueError):
            AzureDevOpsScmProvider(SERVICES, secret=PAT).clone_url('contoso/Payments/_git/payments-api')


class _Live(unittest.TestCase):

    def setUp(self):
        from services.integrations import azure_devops_auth
        from services.integrations.scm import azure_devops
        azure_devops_auth.forget_tokens()
        azure_devops.reset_pacing()
        self.addCleanup(azure_devops_auth.forget_tokens)
        self.addCleanup(azure_devops.reset_pacing)
        patcher = patch('services.integrations.scm.azure_devops.MIN_INTERVAL_SECONDS', 0)
        patcher.start()
        self.addCleanup(patcher.stop)
        _quiet_proxies(self)

    def serve(self, **kwargs):
        fake = FakeAzureDevOpsServer(**kwargs)
        fake.__enter__()
        self.addCleanup(fake.__exit__, None, None, None)
        return fake

    def provider(self, conn, secret=PAT):
        from services.integrations.http import IntegrationHttp
        from services.integrations.scm.azure_devops import AzureDevOpsScmProvider
        view = SimpleNamespace(provider='azure_devops', id=conn.id, api_url=conn.effective_api_url,
                               auth_kind=conn.auth_kind, ca_bundle_pem=conn.ca_bundle_pem, legacy=False)
        http = IntegrationHttp(view, secret=secret, retries=0)
        self.addCleanup(http.close)
        return AzureDevOpsScmProvider(conn, http, secret=secret)


class ServerTest(_Live):

    def test_a_server_pat_test_over_tls_with_the_connection_s_ca(self):
        from tests.intel_feed_http_support import make_certificates
        directory = tempfile.mkdtemp(prefix='intg07a1-tls-')
        import shutil
        self.addCleanup(shutil.rmtree, directory, True)
        ca_file, cert_file, key_file = make_certificates(Path(directory))
        fake = self.serve(tls=(cert_file, key_file), mode='server', pats={PAT}, api_versions=('6.0', '7.0'),
                          tstu=False)
        conn = connection(fake.web_url, edition='self_hosted', api_version='7.0',
                          ca_bundle_pem=Path(ca_file).read_text())
        result = self.provider(conn).test_connection()
        self.assertTrue(result.ok, result)
        self.assertEqual([step['key'] for step in result.info['steps']], ['projects', 'repositories'])
        self.assertNotIn('tstu', result.info)               # a Server sends no TSTU headers
        calls = fake.requests_to('/tfs/DefaultCollection/_apis/projects')
        self.assertEqual(calls[0].query, {'$top': '1', 'api-version': '7.0'})
        self.assertEqual(calls[0].headers['authorization'], basic_value(PAT))
        # Without the CA bundle the same server is not trusted.
        untrusted = self.provider(connection(fake.web_url, edition='self_hosted', api_version='7.0',
                                             connection_id=703)).test_connection()
        self.assertEqual(untrusted.error_class, 'transient')

    def test_an_api_version_the_server_does_not_know(self):
        fake = self.serve(mode='server', pats={PAT}, api_versions=('6.0',))
        result = self.provider(connection(fake.web_url, edition='self_hosted', api_version='7.0')).test_connection()
        self.assertEqual(result.error_class, 'unsupported')
        self.assertIn('API version 7.0', result.message)
        result = self.provider(connection(fake.web_url, edition='self_hosted', api_version='6.0',
                                          connection_id=704)).test_connection()
        self.assertTrue(result.ok, result)

    def test_a_windows_only_server(self):
        fake = self.serve(mode='server', pats={PAT}, unauthenticated='negotiate', api_versions=('7.1',))
        result = self.provider(connection(fake.web_url, edition='self_hosted', api_version='7.1'),
                               secret='not-the-pat-0000').test_connection()
        self.assertEqual(result.error_class, 'unsupported')
        self.assertIn('Windows authentication', result.message)

    def test_a_server_that_takes_basic_but_not_this_pat(self):
        fake = self.serve(mode='server', pats={PAT}, unauthenticated='basic', api_versions=('7.1',))
        result = self.provider(connection(fake.web_url, edition='self_hosted', api_version='7.1'),
                               secret='not-the-pat-0000').test_connection()
        self.assertEqual((result.error_class, result.status), ('auth', 401))


class ServicesShapeTest(_Live):

    def test_services_with_a_pat_and_without_one(self):
        fake = self.serve(pats={PAT}, retry_after=None)
        result = self.provider(connection(fake.web_url)).test_connection()
        self.assertTrue(result.ok, result)
        self.assertEqual(result.info['tstu']['remaining'], 187)
        self.assertEqual(result.info['steps'][1]['repositories'], 2)
        refused = self.provider(connection(fake.web_url, connection_id=705), secret='wrong-pat-00000').test_connection()
        self.assertEqual(refused.error_class, 'auth')
        self.assertIn('sign-in page', refused.message)
        self.assertEqual(len(fake.requests_to('/fabrikam/_apis/projects')), 2)     # no redirect followed

    def test_retry_after_on_a_success_holds_the_next_request(self):
        """D15: Services may send Retry-After with a 200; the connection's next request waits that long."""
        from services.integrations.scm import azure_devops
        fake = self.serve(pats={PAT}, retry_after=2)
        waits = []
        provider = self.provider(connection(fake.web_url))
        provider._pacer = azure_devops.Pacer(provider._pacer.key, sleep=waits.append)
        result = provider.test_connection()
        self.assertTrue(result.ok, result)
        # One wait before each request after the first: the project list, the repository list and (INTG-14 part C3) the
        # identity read; the fake has no `connectionData`, which leaves "signed in as" unread and the test OK.
        self.assertEqual(len(waits), 2)
        self.assertGreater(waits[0], 1.5)
        self.assertLessEqual(waits[0], 2)


if __name__ == '__main__':
    unittest.main()
