"""INTG-08 part D: a finding's link to its file on Bitbucket (plan §3.6, D21).

- `urls.file_url` through `FILE_URL_BUILDERS['bitbucket']`, whose builder takes the connection (the address depends on
  its edition). Cloud: `https://bitbucket.org/<ws>/<repo>/src/<ref>/<path>#lines-N`; the default branch is `HEAD`; the
  ref is one encoded segment (a branch `release/1.2` is `release%2F1.2`). Data Center:
  `<address>/projects/<KEY>/repos/<slug>/browse/<path>?at=<ref>#N`; a commit is `at=<sha>`, a branch
  `at=refs%2Fheads%2F<name>`, a tag `at=refs%2Ftags%2F<name>`, the default branch no `at`; a personal repository is
  under `users/<name>`. No line, no fragment. Paths are encoded segment by segment (a space is `%20`).
- The address is the connection's: another workspace, another context path, a page Bitbucket does not have, or a ref
  with a `.`/`..` segment gets no link.
- GitLab, GitHub and Azure DevOps output is byte for byte what it was; `blob_url` still answers None for Bitbucket
  (it has no connection, and Data Center's shape needs one).
- `code_link_service.code_link` accepts a Bitbucket connection (Cloud and Data Center), label "Bitbucket"; the finding
  page shows "Open in Bitbucket" with the `git-branch` icon, through `safe_href`, and rendering makes no request.
"""
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tests import test_intg_04_blob_links as intg04

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

SHA = intg04.SHA
CLOUD_WEB = 'https://bitbucket.org/octo-corp'
CLOUD_REPO = 'https://bitbucket.org/octo-corp/payments-api'
DC_WEB = 'https://git.corp.example/bitbucket'
DC_REPO = f'{DC_WEB}/projects/PAY/repos/payments-api'
FILE = 'src/payments/db/query_builder.py'


def cloud(web_url=CLOUD_WEB):
    return SimpleNamespace(provider='bitbucket', edition='cloud', web_url=web_url, host='bitbucket.org',
                           hosts=('bitbucket.org',))


def dc(web_url=DC_WEB, host='git.corp.example'):
    return SimpleNamespace(provider='bitbucket', edition='self_hosted', web_url=web_url, host=host, hosts=(host,))


class FileUrlTest(unittest.TestCase):

    def file_url(self, *args, **kwargs):
        from services.integrations.urls import file_url
        return file_url(*args, **kwargs)

    def test_the_table_has_bitbucket(self):
        from services.integrations.urls import FILE_URL_BUILDERS, has_file_url
        self.assertEqual(sorted(FILE_URL_BUILDERS), ['azure_devops', 'bitbucket', 'github', 'gitlab'])
        self.assertTrue(has_file_url('bitbucket'))

    # -- Cloud --------------------------------------------------------------------------------------------------------

    def test_cloud_commit_with_a_line(self):
        self.assertEqual(self.file_url(cloud(), 'octo-corp/payments-api', SHA, FILE, 142, kind='commit'),
                         f'{CLOUD_REPO}/src/{SHA}/{FILE}#lines-142')

    def test_cloud_without_a_line_has_no_fragment(self):
        for line in (None, 0, -3, 'x', '', True, 1.5):
            with self.subTest(line=line):
                self.assertEqual(self.file_url(cloud(), 'octo-corp/payments-api', SHA, 'a.py', line, kind='commit'),
                                 f'{CLOUD_REPO}/src/{SHA}/a.py')

    def test_cloud_branch_tag_and_default(self):
        self.assertEqual(self.file_url(cloud(), 'octo-corp/payments-api', 'release/1.2', 'a.py', 3, kind='branch'),
                         f'{CLOUD_REPO}/src/release%2F1.2/a.py#lines-3')
        self.assertEqual(self.file_url(cloud(), 'octo-corp/payments-api', 'v1.4.0', 'a.py', kind='tag'),
                         f'{CLOUD_REPO}/src/v1.4.0/a.py')
        self.assertEqual(self.file_url(cloud(), 'octo-corp/payments-api', 'HEAD', 'a.py', 5, kind='default'),
                         f'{CLOUD_REPO}/src/HEAD/a.py#lines-5')

    def test_cloud_upper_case_sha_and_address_forms_of_the_repository(self):
        for repo_path in ('octo-corp/payments-api', 'Octo-Corp/Payments-API', 'octo-corp/payments-api/src/main/x'):
            with self.subTest(repo_path=repo_path):
                self.assertEqual(self.file_url(cloud(), repo_path, SHA.upper(), 'a.py', 1, kind='commit'),
                                 f'{CLOUD_REPO}/src/{SHA}/a.py#lines-1')

    def test_cloud_paths_with_spaces_and_other_characters_are_encoded(self):
        self.assertEqual(self.file_url(cloud(), 'octo-corp/payments-api', 'fix#1', 'docs/a b/c#d.py', 7,
                                       kind='branch'),
                         f'{CLOUD_REPO}/src/fix%231/docs/a%20b/c%23d.py#lines-7')
        self.assertEqual(self.file_url(cloud(), 'octo-corp/payments-api', SHA, './src/@scope/x+y.js', kind='commit'),
                         f'{CLOUD_REPO}/src/{SHA}/src/@scope/x+y.js')

    def test_cloud_another_workspace_gets_no_link(self):
        for repo_path in ('other/payments-api', 'octo-corp', 'octo-corp/payments-api/settings/x', ''):
            with self.subTest(repo_path=repo_path):
                self.assertIsNone(self.file_url(cloud(), repo_path, SHA, 'a.py', kind='commit'))

    # -- Data Center --------------------------------------------------------------------------------------------------

    def test_dc_commit_with_a_line(self):
        self.assertEqual(
            self.file_url(dc(), 'bitbucket/projects/PAY/repos/payments-api', SHA, FILE, 142, kind='commit'),
            f'{DC_REPO}/browse/{FILE}?at={SHA}#142')

    def test_dc_without_a_line_has_no_fragment(self):
        self.assertEqual(self.file_url(dc(), 'bitbucket/projects/PAY/repos/payments-api', SHA, 'a.py', None,
                                       kind='commit'),
                         f'{DC_REPO}/browse/a.py?at={SHA}')

    def test_dc_branch_tag_and_default(self):
        repo = 'bitbucket/projects/PAY/repos/payments-api'
        self.assertEqual(self.file_url(dc(), repo, 'main', 'a.py', 9, kind='branch'),
                         f'{DC_REPO}/browse/a.py?at=refs%2Fheads%2Fmain#9')
        self.assertEqual(self.file_url(dc(), repo, 'release/1.2', 'a.py', kind='branch'),
                         f'{DC_REPO}/browse/a.py?at=refs%2Fheads%2Frelease%2F1.2')
        self.assertEqual(self.file_url(dc(), repo, 'refs/heads/main', 'a.py', kind='branch'),
                         f'{DC_REPO}/browse/a.py?at=refs%2Fheads%2Fmain')
        self.assertEqual(self.file_url(dc(), repo, 'v1.4.0', 'a.py', kind='tag'),
                         f'{DC_REPO}/browse/a.py?at=refs%2Ftags%2Fv1.4.0')
        self.assertEqual(self.file_url(dc(), repo, 'HEAD', 'a.py', 2, kind='default'), f'{DC_REPO}/browse/a.py#2')

    def test_without_a_kind_a_sha_is_a_commit_and_a_name_a_branch(self):
        repo = 'bitbucket/projects/PAY/repos/payments-api'
        self.assertEqual(self.file_url(dc(), repo, SHA, 'a.py'), f'{DC_REPO}/browse/a.py?at={SHA}')
        self.assertEqual(self.file_url(dc(), repo, 'main', 'a.py', kind='nonsense'),
                         f'{DC_REPO}/browse/a.py?at=refs%2Fheads%2Fmain')
        self.assertEqual(self.file_url(cloud(), 'octo-corp/payments-api', 'main', 'a.py'),
                         f'{CLOUD_REPO}/src/main/a.py')

    def test_dc_clone_and_browse_shapes_and_a_lower_case_key(self):
        for repo_path in ('bitbucket/scm/pay/payments-api', 'bitbucket/projects/pay/repos/payments-api/browse',
                          'bitbucket/projects/PAY/repos/payments-api/browse/src/x.py'):
            with self.subTest(repo_path=repo_path):
                self.assertEqual(self.file_url(dc(), repo_path, SHA, 'a.py', kind='commit'),
                                 f'{DC_REPO}/browse/a.py?at={SHA}')

    def test_dc_personal_repository(self):
        self.assertEqual(self.file_url(dc(), 'bitbucket/users/john.smith/repos/notes', SHA, 'a b.md', 4,
                                       kind='commit'),
                         f'{DC_WEB}/users/john.smith/repos/notes/browse/a%20b.md?at={SHA}#4')

    def test_dc_without_a_context_path(self):
        root = dc('https://git.corp.example')
        self.assertEqual(self.file_url(root, 'projects/PAY/repos/payments-api', SHA, 'a.py', 1, kind='commit'),
                         f'https://git.corp.example/projects/PAY/repos/payments-api/browse/a.py?at={SHA}#1')

    def test_dc_another_context_path_or_page_gets_no_link(self):
        for repo_path in ('other/projects/PAY/repos/payments-api', 'projects/PAY/repos/payments-api',
                          'bitbucket/projects/PAY/repos/payments-api/settings', 'bitbucket/projects/PAY',
                          'bitbucket/rest/api/latest/projects/PAY/repos/payments-api'):
            with self.subTest(repo_path=repo_path):
                self.assertIsNone(self.file_url(dc(), repo_path, SHA, 'a.py', kind='commit'))

    def test_no_link_for_what_cannot_be_pointed_at(self):
        for connection, repo in ((cloud(), 'octo-corp/payments-api'),
                                 (dc(), 'bitbucket/projects/PAY/repos/payments-api')):
            for ref, path in (('', 'a.py'), ('main', ''), ('main', '../etc/passwd'), ('../../settings', 'a.py'),
                              ('main/./x', 'a.py'), ('a/../b', 'a.py'), ('main', 'https://evil.example/x')):
                with self.subTest(edition=connection.edition, ref=ref, path=path):
                    self.assertIsNone(self.file_url(connection, repo, ref, path, kind='branch'))

    # -- the other providers do not move ------------------------------------------------------------------------------

    def test_gitlab_github_and_azure_devops_are_unchanged(self):
        from services.integrations.urls import blob_url
        gitlab = SimpleNamespace(provider='gitlab', edition='cloud', web_url='https://code.example.com',
                                 host='code.example.com', hosts=('code.example.com',))
        github = SimpleNamespace(provider='github', edition='cloud', web_url='https://github.com', host='github.com',
                                 hosts=('github.com',))
        for connection, repo_path, ref, path, line in (
                (gitlab, 'grp/sub/app', SHA, 'src/a.py', 12),
                (gitlab, 'g/r', 'release/1.2', 'a b/c#d.py', 3),
                (github, 'octo-corp/payments-api', SHA, FILE, 142),
                (github, 'o/r', 'fix#1', 'src\\win\\x.cs', None)):
            for kind in (None, 'commit', 'branch', 'default'):
                with self.subTest(provider=connection.provider, ref=ref, kind=kind):
                    expected = blob_url(connection.provider, f'{connection.web_url}/{repo_path}', ref, path, line)
                    self.assertIsNotNone(expected)
                    self.assertEqual(self.file_url(connection, repo_path, ref, path, line, kind=kind), expected)
        ado = SimpleNamespace(provider='azure_devops', edition='cloud', web_url='https://dev.azure.com/fabrikam',
                              host='dev.azure.com', hosts=('dev.azure.com', 'fabrikam.visualstudio.com'))
        self.assertEqual(
            self.file_url(ado, 'fabrikam/Payments/_git/payments-api', SHA, 'a.py', 12, kind='commit'),
            f'https://dev.azure.com/fabrikam/Payments/_git/payments-api?path=%2Fa.py&version=GC{SHA}&line=12'
            f'&lineEnd=12&lineStartColumn=1&lineEndColumn=1&lineStyle=plain&_a=contents')

    def test_blob_url_still_has_no_bitbucket_address(self):
        from services.integrations.urls import blob_url
        self.assertIsNone(blob_url('bitbucket', CLOUD_REPO, 'main', 'a.py'))
        self.assertIsNone(blob_url('bitbucket', DC_REPO, 'main', 'a.py'))


class _BitbucketDb(intg04._Db):

    def bitbucket_connection(self, edition='cloud', **overrides):
        from models.native import NativeIntegrationConnection
        if edition == 'cloud':
            fields = dict(name='Bitbucket (octo-corp)', web_url=CLOUD_WEB, host='bitbucket.org',
                          auth_kind='bitbucket_api_token')
        else:
            fields = dict(name='Bitbucket DC', web_url=DC_WEB, host='git.corp.example',
                          auth_kind='bitbucket_http_token')
        fields.update(provider='bitbucket', edition=edition, scm_enabled=True, issues_enabled=False, enabled=True)
        fields.update(overrides)
        row = NativeIntegrationConnection(**fields)
        self.db.session.add(row)
        self.db.session.commit()
        return row


class CodeLinkTest(_BitbucketDb):

    def test_cloud_at_the_scanned_commit_with_the_line(self):
        self.bitbucket_connection()
        link = self.link(self.finding(f'{CLOUD_REPO}.git'))
        self.assertEqual(link['url'], f'{CLOUD_REPO}/src/{SHA}/{FILE}#lines-142')
        self.assertEqual((link['provider'], link['label'], link['kind'], link['immutable'], link['short_ref']),
                         ('bitbucket', 'Bitbucket', 'commit', True, SHA[:7]))
        self.assertIsNone(link['historical_url'])
        self.assertEqual(self.rec.calls, [])

    def test_dc_at_the_scanned_commit_with_the_line(self):
        self.bitbucket_connection('self_hosted')
        link = self.link(self.finding(f'{DC_REPO}/browse'))
        self.assertEqual(link['url'], f'{DC_REPO}/browse/{FILE}?at={SHA}#142')
        self.assertEqual(link['label'], 'Bitbucket')
        self.assertEqual(self.rec.calls, [])

    def test_dc_clone_address_without_a_commit_opens_the_branch(self):
        self.bitbucket_connection('self_hosted')
        link = self.link(self.finding('https://git.corp.example/bitbucket/scm/pay/payments-api.git', commit=None,
                                      branch='release/2.0', line=None))
        self.assertEqual(link['url'], f'{DC_REPO}/browse/{FILE}?at=refs%2Fheads%2Frelease%2F2.0')
        self.assertEqual((link['kind'], link['immutable']), ('branch', False))

    def test_cloud_default_branch(self):
        self.bitbucket_connection()
        link = self.link(self.finding(CLOUD_REPO, commit=None, branch=None, line=8))
        self.assertEqual((link['kind'], link['ref']), ('default', 'HEAD'))
        self.assertEqual(link['url'], f'{CLOUD_REPO}/src/HEAD/{FILE}#lines-8')

    def test_an_earlier_scans_commit_is_a_second_link(self):
        from services.source_provenance import KIND_BRANCH, SourceRef
        self.bitbucket_connection()
        finding = self.finding(CLOUD_REPO, commit=None)
        older = 'a' * 40
        source = SourceRef(ref='main', kind=KIND_BRANCH, immutable=False, detail='x', historical=older)
        with patch('services.source_provenance.resolve_source_ref', return_value=source):
            link = self.link(finding)
        self.assertEqual(link['url'], f'{CLOUD_REPO}/src/main/{FILE}#lines-142')
        self.assertEqual(link['historical_url'], f'{CLOUD_REPO}/src/{older}/{FILE}#lines-142')

    def test_another_workspace_a_disabled_connection_a_web_or_os_finding_get_no_link(self):
        row = self.bitbucket_connection()
        self.assertIsNone(self.link(self.finding('https://bitbucket.org/other-ws/payments-api')))
        # SEC-14b: a user name in the address is removed before it is stored, so the link carries none.
        named = self.link(self.finding('https://alice@bitbucket.org/octo-corp/payments-api.git', project_name='p1'))
        self.assertTrue(named['url'].startswith(f'{CLOUD_REPO}/src/'), named['url'])
        self.assertNotIn('alice', named['url'])
        self.assertIsNone(self.link(self.finding(CLOUD_REPO, project_name='p2'), 'dast'))
        self.assertIsNone(self.link(self.finding(CLOUD_REPO, project_name='p3'), 'os'))
        row.enabled = False
        self.db.session.commit()
        self.assertIsNone(self.link(self.finding(CLOUD_REPO, project_name='p4')))
        self.assertEqual(self.rec.calls, [])


class FindingPageTest(_BitbucketDb):

    def setUp(self):
        super().setUp()
        from models import User
        admin = User(id='intg08d-admin', name='Admin', email='intg08d-admin@test.example')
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

    def test_open_in_bitbucket_with_the_line_the_icon_and_no_request(self):
        self.bitbucket_connection()
        body = self.page(self.finding(CLOUD_REPO))
        self.assertIn(f'href="{CLOUD_REPO}/src/{SHA}/{FILE}#lines-142"', body)
        self.assertIn('Open in Bitbucket', body)
        self.assertIn('data-code-link="bitbucket"', body)
        start = body.index('data-code-link="bitbucket"')
        self.assertIn('#git-branch"', body[start:start + 600])
        self.assertIn('rel="noopener noreferrer"', body)
        self.assertIn('scanned revision', body)
        self.assertEqual(self.rec.calls, [])

    def test_dc_link_on_the_page(self):
        self.bitbucket_connection('self_hosted')
        body = self.page(self.finding(DC_REPO, commit=None, branch='main', line=None))
        self.assertIn(f'href="{DC_REPO}/browse/{FILE}?at=refs%2Fheads%2Fmain"', body)
        self.assertIn('branch, may have moved', body)
        self.assertEqual(self.rec.calls, [])

    def test_the_address_goes_through_safe_href(self):
        self.bitbucket_connection()
        finding = self.finding(CLOUD_REPO)
        bad = {'url': 'javascript:alert(1)', 'provider': 'bitbucket', 'label': 'Bitbucket', 'kind': 'commit',
               'immutable': True, 'ref': SHA, 'short_ref': SHA[:7], 'historical_url': 'javascript:alert(2)',
               'historical_short': 'aaaaaaa'}
        with patch('services.code_link_service.code_link', return_value=bad):
            body = self.page(finding)
        self.assertIn('data-code-link="bitbucket"', body)
        self.assertNotIn('javascript:alert', body)


if __name__ == '__main__':
    unittest.main()
