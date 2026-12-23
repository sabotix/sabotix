"""INTG-07 part D: a finding's link to its file on Azure DevOps (plan §3.6).

- `urls.file_url` and the per-provider builder table `FILE_URL_BUILDERS`: the builder takes the connection, not its web
  address. Azure DevOps' address is a query string: `<web>/<project>/_git/<repo>?path=%2F<path>&version=GC<sha>&line=N&
  lineEnd=N&lineStartColumn=1&lineEndColumn=1&lineStyle=plain&_a=contents`; `GC` commit, `GB` branch (its `/`
  encoded), `GT` tag, no `version` for the default branch; the line parameters come together or not at all; the path
  is encoded (a `/` and a `+` too: they are query values); a ref with a `.`/`..` segment, another organization, a path
  without `_git` or with something after the repository gets no link.
- GitLab and GitHub output is byte for byte what `blob_url` gives (the INTG-04 assertions, run through the table).
- `code_link_service.code_link` accepts an Azure DevOps connection: the legacy `{org}.visualstudio.com` address too,
  the commit first, the branch marked as one that may have moved, an earlier scan's commit as a second link; another
  organization, a disabled connection, a web or OS finding: no link.
- The finding page shows "Open in Azure DevOps" through `safe_href`, and rendering makes no request at all.
"""
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tests import test_intg_04_blob_links as intg04

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

SHA = intg04.SHA
ORG = 'https://dev.azure.com/fabrikam'
REPO = 'fabrikam/Payments/_git/payments-api'
BASE = f'{ORG}/Payments/_git/payments-api'
LINE = 'line=12&lineEnd=12&lineStartColumn=1&lineEndColumn=1&lineStyle=plain'


def ado(web_url=ORG, host='dev.azure.com', edition='cloud'):
    return SimpleNamespace(provider='azure_devops', edition=edition, web_url=web_url, host=host,
                           hosts=(host, 'fabrikam.visualstudio.com') if edition == 'cloud' else (host,))


def web(provider, web_url, host):
    return SimpleNamespace(provider=provider, edition='cloud', web_url=web_url, host=host, hosts=(host,))


class FileUrlTest(unittest.TestCase):

    def file_url(self, *args, **kwargs):
        from services.integrations.urls import file_url
        return file_url(*args, **kwargs)

    def test_the_table_has_the_providers_and_the_builder_takes_the_connection(self):
        from services.integrations.urls import FILE_URL_BUILDERS, has_file_url
        # INTG-08 part D added Bitbucket (`test_intg_08_bitbucket_blob_links.py`); a provider without an entry still
        # gets no link.
        self.assertEqual(sorted(FILE_URL_BUILDERS), ['azure_devops', 'bitbucket', 'github', 'gitlab'])
        self.assertTrue(all(has_file_url(name) for name in FILE_URL_BUILDERS))
        self.assertFalse(has_file_url('gitea'))
        self.assertFalse(has_file_url(None))
        self.assertIsNone(self.file_url(SimpleNamespace(provider='gitea', web_url='https://gitea.example',
                                                        host='gitea.example'), 'o/r', 'main', 'a.py'))

    def test_a_commit_with_a_line(self):
        self.assertEqual(
            self.file_url(ado(), REPO, SHA, 'src/payments/db/query_builder.py', 12, kind='commit'),
            f'{BASE}?path=%2Fsrc%2Fpayments%2Fdb%2Fquery_builder.py&version=GC{SHA}&{LINE}&_a=contents')

    def test_a_branch_keeps_its_slash_encoded(self):
        self.assertEqual(self.file_url(ado(), REPO, 'release/1.2', 'a.py', 12, kind='branch'),
                         f'{BASE}?path=%2Fa.py&version=GBrelease%2F1.2&{LINE}&_a=contents')

    def test_a_tag(self):
        self.assertEqual(self.file_url(ado(), REPO, 'v1.4.0', 'a.py', None, kind='tag'),
                         f'{BASE}?path=%2Fa.py&version=GTv1.4.0&_a=contents')

    def test_no_line_means_no_line_parameters(self):
        for line in (None, 0, -3, 'x', '', True, 1.5):
            with self.subTest(line=line):
                self.assertEqual(self.file_url(ado(), REPO, SHA, 'a.py', line, kind='commit'),
                                 f'{BASE}?path=%2Fa.py&version=GC{SHA}&_a=contents')

    def test_the_default_branch_names_no_version(self):
        self.assertEqual(self.file_url(ado(), REPO, 'HEAD', 'a.py', 3, kind='default'),
                         f'{BASE}?path=%2Fa.py&line=3&lineEnd=3&lineStartColumn=1&lineEndColumn=1&lineStyle=plain'
                         f'&_a=contents')

    def test_without_a_kind_a_sha_is_a_commit_and_a_name_a_branch(self):
        self.assertIn(f'version=GC{SHA}&', self.file_url(ado(), REPO, SHA, 'a.py'))
        self.assertIn('version=GBmain&', self.file_url(ado(), REPO, 'main', 'a.py'))
        self.assertIn('version=GBmain&', self.file_url(ado(), REPO, 'main', 'a.py', kind='nonsense'))

    def test_names_and_paths_are_encoded_where_they_would_break_the_address(self):
        url = self.file_url(ado(), 'fabrikam/Fabrikam%20Fiber/_git/my%20repo', 'fix#1', 'src\\win\\a b/c#d+e.cs', 7,
                            kind='branch')
        self.assertEqual(
            url, f'{ORG}/Fabrikam%20Fiber/_git/my%20repo?path=%2Fsrc%2Fwin%2Fa%20b%2Fc%23d%2Be.cs&version=GBfix%231'
                 f'&line=7&lineEnd=7&lineStartColumn=1&lineEndColumn=1&lineStyle=plain&_a=contents')
        self.assertEqual(self.file_url(ado(), REPO, 'main', './src/@scope/x.js', kind='branch'),
                         f'{BASE}?path=%2Fsrc%2F%40scope%2Fx.js&version=GBmain&_a=contents')

    def test_a_repository_named_after_its_project(self):
        self.assertEqual(self.file_url(ado(), 'fabrikam/_git/Payments', 'main', 'a.py', kind='branch'),
                         f'{ORG}/Payments/_git/Payments?path=%2Fa.py&version=GBmain&_a=contents')

    def test_the_legacy_visualstudio_address_is_the_same_repository_on_the_connections_web_address(self):
        self.assertEqual(self.file_url(ado(), 'Payments/_git/payments-api', SHA, 'a.py', kind='commit'),
                         f'{BASE}?path=%2Fa.py&version=GC{SHA}&_a=contents')
        self.assertEqual(self.file_url(ado(), 'DefaultCollection/Payments/_git/payments-api', SHA, 'a.py',
                                       kind='commit'),
                         f'{BASE}?path=%2Fa.py&version=GC{SHA}&_a=contents')

    def test_a_server_collection(self):
        server = ado('https://tfs.corp.example/tfs/DefaultCollection', 'tfs.corp.example', edition='self_hosted')
        self.assertEqual(
            self.file_url(server, 'tfs/DefaultCollection/Proj/_git/repo', SHA, 'a.py', 4, kind='commit'),
            f'https://tfs.corp.example/tfs/DefaultCollection/Proj/_git/repo?path=%2Fa.py&version=GC{SHA}'
            f'&line=4&lineEnd=4&lineStartColumn=1&lineEndColumn=1&lineStyle=plain&_a=contents')
        self.assertIsNone(self.file_url(server, 'tfs/Other/Proj/_git/repo', SHA, 'a.py'))

    def test_the_address_is_the_connections_never_the_paths(self):
        # A repository path cannot move the link to another host or organization.
        for repo_path in ('other-org/Payments/_git/payments-api', 'Payments/payments-api', 'fabrikam/Payments',
                          'fabrikam/Payments/_git/payments-api/pullrequests', 'fabrikam/Payments/_git/..',
                          'https://evil.example/fabrikam/Payments/_git/x', ''):
            with self.subTest(repo_path=repo_path):
                self.assertIsNone(self.file_url(ado(), repo_path, SHA, 'a.py', kind='commit'))

    def test_no_link_for_what_cannot_be_pointed_at(self):
        for args in ((REPO, '', 'a.py'), (REPO, 'main', ''), (REPO, 'main', '../etc/passwd'),
                     (REPO, '../../settings', 'a.py'), (REPO, 'main/./x', 'a.py'), (REPO, 'a/../b', 'a.py'),
                     (REPO, 'main', 'https://evil.example/x'), (REPO, 'main', 'a/./b.py')):
            with self.subTest(args=args):
                self.assertIsNone(self.file_url(ado(), *args, kind='branch'))

    def test_gitlab_and_github_come_out_byte_for_byte_as_blob_url_gives_them(self):
        from services.integrations.urls import blob_url
        cases = (
            ('gitlab', web('gitlab', 'https://code.example.com', 'code.example.com'), 'grp/sub/app', SHA,
             'src/a.py', 12),
            ('github', web('github', 'https://github.com', 'github.com'), 'octo-corp/payments-api', SHA,
             'src/payments/db/query_builder.py', 142),
            ('github', web('github', 'https://octocorp.ghe.com', 'octocorp.ghe.com'), 'team/app', 'main', 'a.go', None),
            ('github', web('github', 'https://git.corp.example/', 'git.corp.example'), 'team/app', 'main', 'a.go', '7'),
            ('gitlab', web('gitlab', 'https://code.example.com', 'code.example.com'), 'g/r', 'release/1.2',
             'a b/c#d.py', 3),
            ('github', web('github', 'https://github.com', 'github.com'), 'o/r', 'fix#1', 'src\\win\\x.cs', None),
            ('github', web('github', 'https://github.com', 'github.com'), 'o/r', 'main', './src/@scope/x+y.js', 0),
        )
        for provider, connection, repo_path, ref, path, line in cases:
            for kind in (None, 'commit', 'branch', 'default'):
                with self.subTest(provider=provider, ref=ref, path=path, kind=kind):
                    repo_web_url = f"{connection.web_url.rstrip('/')}/{repo_path}"
                    expected = blob_url(provider, repo_web_url, ref, path, line)
                    self.assertIsNotNone(expected)
                    self.assertEqual(self.file_url(connection, repo_path, ref, path, line, kind=kind), expected)
        self.assertEqual(
            self.file_url(cases[0][1], 'grp/sub/app', SHA, 'src/a.py', 12, kind='commit'),
            f'https://code.example.com/grp/sub/app/-/blob/{SHA}/src/a.py#L12')
        for provider, connection, repo_path, ref, path in (
                ('github', cases[1][1], 'o/r', '../../settings', 'a.py'),
                ('gitlab', cases[0][1], 'g/r', 'main/./x', 'a.py'),
                ('github', cases[1][1], 'o/r', 'main', '../etc/passwd')):
            self.assertIsNone(self.file_url(connection, repo_path, ref, path))

    def test_blob_url_still_gives_no_address_to_a_provider_that_needs_the_connection(self):
        from services.integrations.urls import blob_url
        self.assertIsNone(blob_url('azure_devops', f'{BASE}', 'main', 'a.py'))
        self.assertIsNone(blob_url('bitbucket', 'https://bitbucket.org/o/r', 'main', 'a.py'))


class _AdoDb(intg04._Db):

    def ado_connection(self, **overrides):
        from models.native import NativeIntegrationConnection
        fields = dict(provider='azure_devops', edition='cloud', name='Azure DevOps (fabrikam)', web_url=ORG,
                      host='dev.azure.com', auth_kind='basic_pat', scm_enabled=True, issues_enabled=False,
                      enabled=True)
        fields.update(overrides)
        row = NativeIntegrationConnection(**fields)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def ado_finding(self, uri, **kwargs):
        kwargs.setdefault('file_path', 'src/payments/db/query_builder.py')
        kwargs.setdefault('project_name', 'payments-api')
        return self.finding(uri, **kwargs)


class CodeLinkTest(_AdoDb):

    URI = 'https://dev.azure.com/fabrikam/Payments/_git/payments-api'

    def test_at_the_scanned_commit_with_the_line(self):
        self.ado_connection()
        link = self.link(self.ado_finding(self.URI))
        self.assertEqual(link['url'], f'{BASE}?path=%2Fsrc%2Fpayments%2Fdb%2Fquery_builder.py&version=GC{SHA}'
                                      f'&line=142&lineEnd=142&lineStartColumn=1&lineEndColumn=1&lineStyle=plain'
                                      f'&_a=contents')
        self.assertEqual((link['provider'], link['label'], link['kind'], link['immutable'], link['short_ref']),
                         ('azure_devops', 'Azure DevOps', 'commit', True, SHA[:7]))
        self.assertIsNone(link['historical_url'])
        self.assertEqual(self.rec.calls, [])

    def test_the_legacy_visualstudio_address_is_the_same_connection(self):
        self.ado_connection()
        link = self.link(self.ado_finding('https://fabrikam.visualstudio.com/Payments/_git/payments-api'))
        self.assertTrue(link['url'].startswith(f'{BASE}?path='), link['url'])

    def test_a_user_name_in_the_address_is_not_part_of_the_link(self):
        self.ado_connection()
        link = self.link(self.ado_finding('https://fabrikam@dev.azure.com/fabrikam/Payments/_git/payments-api'))
        # SEC-14b: the address is stored without its userinfo, so the link is the plain repository's and the user name
        # never reaches it.
        self.assertTrue(link['url'].startswith(f'{BASE}?path='), link['url'])
        self.assertNotIn('fabrikam@', link['url'])

    def test_without_a_commit_the_branch_and_it_says_so(self):
        self.ado_connection()
        link = self.link(self.ado_finding(self.URI, commit=None, branch='release/2.0', line=None))
        self.assertEqual(link['url'], f'{BASE}?path=%2Fsrc%2Fpayments%2Fdb%2Fquery_builder.py'
                                      f'&version=GBrelease%2F2.0&_a=contents')
        self.assertEqual((link['kind'], link['immutable'], link['short_ref']), ('branch', False, 'release/2.0'))

    def test_without_either_the_default_branch_and_no_version(self):
        self.ado_connection()
        link = self.link(self.ado_finding(self.URI, commit=None, branch=None, line=5))
        self.assertEqual((link['kind'], link['immutable'], link['ref']), ('default', False, 'HEAD'))
        self.assertNotIn('version=', link['url'])
        self.assertIn('line=5&', link['url'])

    def test_an_earlier_scans_commit_is_a_second_link(self):
        from services.source_provenance import KIND_BRANCH, SourceRef
        self.ado_connection()
        finding = self.ado_finding(self.URI, commit=None)
        older = 'a' * 40
        source = SourceRef(ref='main', kind=KIND_BRANCH, immutable=False, detail='x', historical=older)
        with patch('services.source_provenance.resolve_source_ref', return_value=source):
            link = self.link(finding)
        self.assertIn('version=GBmain&', link['url'])
        self.assertIn(f'version=GC{older}&', link['historical_url'])
        self.assertEqual(link['historical_short'], 'aaaaaaa')

    def test_another_organization_a_disabled_connection_a_web_or_os_finding_get_no_link(self):
        row = self.ado_connection()
        self.assertIsNone(self.link(self.ado_finding('https://dev.azure.com/other-org/Payments/_git/payments-api')))
        self.assertIsNone(self.link(self.ado_finding(self.URI, project_name='p2'), 'dast'))
        self.assertIsNone(self.link(self.ado_finding(self.URI, project_name='p3'), 'os'))
        self.assertIsNone(self.link(self.ado_finding(self.URI, project_name='p4', file_path='https://x.example/a')))
        row.enabled = False
        self.db.session.commit()
        self.assertIsNone(self.link(self.ado_finding(self.URI, project_name='p5')))
        self.assertEqual(self.rec.calls, [])

    def test_the_virtual_legacy_token_connection_has_no_organization_and_gives_no_link(self):
        self.settings.set('AZURE_DEVOPS_TOKEN', 'legacy-boards-token-0123456789')
        self.assertIsNone(self.link(self.ado_finding(self.URI)))
        self.assertEqual(self.rec.calls, [])


class FindingPageTest(_AdoDb):

    URI = CodeLinkTest.URI

    def setUp(self):
        super().setUp()
        from models import User
        admin = User(id='intg07d-admin', name='Admin', email='intg07d-admin@test.example')
        admin.role = 'admin'
        self.db.session.add(admin)
        self.db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True

    def page(self, finding):
        response = self.client.get(f'/finding/{finding.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_open_in_azure_devops_with_the_revision_and_no_request(self):
        self.ado_connection()
        body = self.page(self.ado_finding(self.URI))
        href = (f'{BASE}?path=%2Fsrc%2Fpayments%2Fdb%2Fquery_builder.py&amp;version=GC{SHA}&amp;line=142'
                f'&amp;lineEnd=142&amp;lineStartColumn=1&amp;lineEndColumn=1&amp;lineStyle=plain&amp;_a=contents')
        self.assertIn(f'href="{href}"', body)
        self.assertIn('Open in Azure DevOps', body)
        self.assertIn('data-code-link="azure_devops"', body)
        self.assertIn('rel="noopener noreferrer"', body)
        self.assertIn('scanned revision', body)
        self.assertEqual(self.rec.calls, [])

    def test_a_branch_finding_says_the_branch_may_have_moved(self):
        self.ado_connection()
        body = self.page(self.ado_finding(self.URI, commit=None, branch='main', line=None))
        self.assertIn('version=GBmain', body)
        self.assertIn('branch, may have moved', body)
        self.assertEqual(self.rec.calls, [])

    def test_the_address_goes_through_safe_href(self):
        self.ado_connection()
        finding = self.ado_finding(self.URI)
        bad = {'url': 'javascript:alert(1)', 'provider': 'azure_devops', 'label': 'Azure DevOps', 'kind': 'commit',
               'immutable': True, 'ref': SHA, 'short_ref': SHA[:7], 'historical_url': 'javascript:alert(2)',
               'historical_short': 'aaaaaaa'}
        with patch('services.code_link_service.code_link', return_value=bad):
            body = self.page(finding)
        self.assertIn('data-code-link="azure_devops"', body)
        self.assertNotIn('javascript:alert', body)

    def test_no_connection_no_link(self):
        body = self.page(self.ado_finding(self.URI))
        self.assertNotIn('data-code-link', body)
        self.assertEqual(self.rec.calls, [])


if __name__ == '__main__':
    unittest.main()
